# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Runtime settings shared by all stages (config/settings.yaml), with environment overrides for CI.

Each stage reads its own section: `sources` (intel), `fuzzy_threshold` (detect), `policy` (verdict),
`llm` (every stage that calls a model). The policy is kept as a plain mapping here and parsed by
verdict, so that core does not depend on any stage.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

CVELIST_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve_id}.json"
DELTA_LOG_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CERTFR_URL = "https://www.cert.ssi.gouv.fr"
GTI_URL = "https://www.virustotal.com/api/v3"
REDHAT_URL = "https://access.redhat.com/hydra/rest/securitydata/cve/{cve_id}.json"
OSV_URL = "https://api.osv.dev/v1/vulns/{id}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class SourceSettings:
    cve_record_url: str = CVELIST_URL
    delta_log_url: str = DELTA_LOG_URL
    kev_url: str = KEV_URL
    epss_url: str = EPSS_URL
    certfr_url: str = CERTFR_URL
    timeout_seconds: float = 30
    cache_dir: str = ".cache"
    cve_cache_hours: float = 12
    feed_cache_hours: float = 6
    fetch_workers: int = 8  # parallel CVE record downloads (scanner runs request thousands)
    # Google Threat Intelligence (VirusTotal API v3): vulnerability objects. Only CVE ids are sent.
    gti_enabled: bool = False
    # v0.29.2: what GTI is asked for. all: the facts of each CVE (lookups), the searches on the tenants'
    # technologies and the radar's search; radar: the radar's search only (a few calls a day).
    gti_scope: str = "all"
    gti_url: str = GTI_URL
    gti_api_key_env: str = "GTI_API_KEY"
    gti_cache_hours: float = 24
    gti_workers: int = 4
    gti_max_calls: int = 2000  # network lookups per request (cached answers are free); most urgent CVEs first
    # v0.29.0: the calls of a day (UTC), every request and every tenant of this cache together, kept on
    # the cache volume: a run asked in 29 batches was not capped at all by gti_max_calls. 0: no cap.
    gti_daily_calls: int = 1000
    # v0.29.0: a CVE unknown to GTI (404, the majority) is not asked again for this long.
    gti_missing_hours: float = 72
    # The shared intelligence service (D17, v0.22.0): records collected and enriched once for every
    # tenant, the radar's events. Empty: the job reads the sources itself, as before.
    intel_url: str = ""
    intel_token_file: str = ""  # file holding the reading token of the shared service
    # Package advisories of the distributions (D20, v0.23.0): which source packages a CVE affects and
    # from which version they are fixed, read by CVE id only, for the watch's inventory matching.
    packages_sources: list[str] = field(default_factory=lambda: ["redhat", "debian", "ubuntu"])
    redhat_url: str = REDHAT_URL
    osv_url: str = OSV_URL
    packages_cache_hours: float = 12
    # v0.41.1: every CVE of a product installed beside the distribution's packages, or declared with its
    # version: the NVD is asked for the product's name, never told who runs it. Empty: not asked.
    nvd_url: str = NVD_URL
    nvd_cache_hours: float = 20
    # The shared service unreachable: read the sources directly (default), or fail (v0.23.4: a tenant
    # that must never reach the Internet).
    intel_fallback: bool = True
    # A relay of the public sources (v0.23.4, topology R): the requests to the hosts listed go to
    # `<relay_url>/<host>/<path>` with the relay's token, never a request carrying credentials.
    relay_url: str = ""
    relay_hosts: list[str] = field(default_factory=list)
    relay_token_file: str = ""

    def relay_token(self) -> str:
        if self.relay_token_file and Path(self.relay_token_file).is_file():
            return Path(self.relay_token_file).read_text(encoding="utf-8").strip()
        return env("RELAY_TOKEN")

    @property
    def gti_api_key(self) -> str | None:
        return os.environ.get(self.gti_api_key_env) or None


def _present(path: str) -> str:
    """The path when it names a file with something in it, else ""."""
    try:
        return path if path and os.path.getsize(path) > 0 else ""
    except OSError:
        return ""


def ssl_context(ca_file: str):  # noqa: ANN201
    """A context that trusts the system's CAs and those of `ca_file`."""
    import ssl

    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cafile=ca_file)
    return ctx


@dataclass
class LlmSettings:
    enabled: bool = False
    base_url: str = "http://localhost:8000/v1"
    model: str = "openai/gpt-oss-120b"
    api_key_env: str = "LLM_API_KEY"
    timeout_seconds: float = 180
    max_retries: int = 2
    ssvc_inputs: bool = True
    match_adjudication: bool = True
    rationale: bool = True
    rationale_for: list[str] = field(default_factory=lambda: ["ACT", "ATTEND"])  # template for the rest
    max_calls: int = 300  # LLM calls per client run; beyond, templates and defaults (flagged)
    max_consecutive_errors: int = 3  # then the LLM is considered down for the rest of the run
    # v0.28.0: questions not answered in time, consecutive or not, before the LLM is left aside for
    # the rest of the run (an answer from the cache between two of them no longer hides them).
    max_timeouts: int = 3
    parallel: int = 4  # concurrent LLM requests (vLLM batches them)
    # A reasoning model's thinking (Qwen3, v0.23.7): "off" or "on" sends chat_template_kwargs
    # enable_thinking to vLLM; "" sends nothing (other servers may refuse the field). Off, a
    # structured answer comes without the long reasoning before it: many times faster.
    thinking: str = ""
    # The model's family and the level of reasoning asked (v0.23.8, ngvm/llm/families.py): family
    # qwen3 | gemma | gpt-oss | mistral | generic, empty to find it from the model's name; reasoning
    # off | low | medium | high, empty for the model's default (or `thinking` above).
    family: str = ""
    reasoning: str = ""
    # Answers kept from one run to the next (v0.23.7): the same question (model, prompt, schema)
    # is not asked again. A JSON file on a kept volume; "" keeps nothing.
    cache_file: str = ""
    cache_days: int = 30  # an answer not used for this many days is forgotten
    # A client certificate for an endpoint behind mutual TLS (v0.23.14): PEM files, both or none; a
    # path to a missing or empty file counts as none (the tenant's Secret has the keys or not). And
    # the CA that signs the endpoint's certificate, when it is not in the system's ("" for those).
    client_cert_file: str = ""
    client_key_file: str = ""
    ca_file: str = ""

    def tls(self) -> dict[str, Any]:
        """The httpx arguments for the endpoint's TLS: `cert` and `verify`, those that apply."""
        cert, key = _present(self.client_cert_file), _present(self.client_key_file)
        if bool(cert) != bool(key):
            raise ValueError("llm: a client certificate needs both its certificate and its key")
        ca = _present(self.ca_file)
        if not cert and not ca:
            return {}
        from .tls import default_context

        # The system's CAs and the endpoint's; the client certificate in the same context (v0.23.17:
        # never `cert=` beside `verify`, ngvm.tls).
        ctx = ssl_context(ca) if ca else default_context()
        if cert:
            ctx.load_cert_chain(cert, key)
        return {"verify": ctx}

    @property
    def api_key(self) -> str | None:
        return os.environ.get(self.api_key_env) or None

    @property
    def base_urls(self) -> list[str]:
        """The endpoints serving the model, in order of preference: `base_url` is one URL, several
        separated by `,` or `;` (NGVM_LLM_BASE_URL), or a list in settings.yaml (since v0.15.0)."""
        raw = self.base_url if isinstance(self.base_url, list) else re.split(r"[,;\s]+", str(self.base_url))
        return [u.strip().rstrip("/") for u in raw if u and u.strip()]


@dataclass
class Settings:
    sources: SourceSettings = field(default_factory=SourceSettings)
    llm: LlmSettings = field(default_factory=LlmSettings)
    policy: dict[str, Any] = field(default_factory=dict)
    fuzzy_threshold: float = 0.75


# NGVM_* is the current prefix; VERDICT_* is still accepted so existing CI variables keep working.
_ENV_OVERRIDES = {
    "LLM_ENABLED": ("llm", "enabled"),
    "LLM_BASE_URL": ("llm", "base_url"),
    "LLM_MODEL": ("llm", "model"),
    "LLM_MAX_CALLS": ("llm", "max_calls"),
    "LLM_THINKING": ("llm", "thinking"),
    "LLM_FAMILY": ("llm", "family"),
    "LLM_REASONING": ("llm", "reasoning"),
    "LLM_CACHE_FILE": ("llm", "cache_file"),
    "LLM_CLIENT_CERT_FILE": ("llm", "client_cert_file"),
    "LLM_CLIENT_KEY_FILE": ("llm", "client_key_file"),
    "LLM_CA_FILE": ("llm", "ca_file"),
    "CACHE_DIR": ("sources", "cache_dir"),
    "CVE_RECORD_URL": ("sources", "cve_record_url"),
    "GTI_ENABLED": ("sources", "gti_enabled"),
    "GTI_SCOPE": ("sources", "gti_scope"),
    "GTI_MAX_CALLS": ("sources", "gti_max_calls"),
    "GTI_DAILY_CALLS": ("sources", "gti_daily_calls"),
    "GTI_CACHE_HOURS": ("sources", "gti_cache_hours"),
    "GTI_MISSING_HOURS": ("sources", "gti_missing_hours"),
    "INTEL_URL": ("sources", "intel_url"),
    "INTEL_TOKEN_FILE": ("sources", "intel_token_file"),
    "INTEL_FALLBACK": ("sources", "intel_fallback"),
    "RELAY_URL": ("sources", "relay_url"),
    "RELAY_HOSTS": ("sources", "relay_hosts"),
    "RELAY_TOKEN_FILE": ("sources", "relay_token_file"),
}
ENV_PREFIXES = ("NGVM_", "A2VM_", "VERDICT_")
LEGACY_PREFIXES = ENV_PREFIXES[1:]  # read when the NGVM_ name is absent, with a warning (removed later)
_warned: set[str] = set()


def _legacy_warning(old: str, new: str) -> None:
    if old not in _warned:
        _warned.add(old)
        print(f"WARN  CI/CD variable {old} is deprecated: rename it {new}", file=sys.stderr)


def env(name: str, default: str = "", environ: Mapping[str, str] | None = None) -> str:
    """NGVM_<name>, else a legacy A2VM_<name> (with a warning), else the default."""
    source = os.environ if environ is None else environ
    if f"NGVM_{name}" in source:
        return source[f"NGVM_{name}"]
    for prefix in LEGACY_PREFIXES:
        if prefix + name in source:
            _legacy_warning(prefix + name, f"NGVM_{name}")
            return source[prefix + name]
    return default


def _coerce(current: Any, raw: str) -> Any:
    if isinstance(current, bool):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(current, float):
        return float(raw)
    if isinstance(current, int):
        return int(raw)
    if isinstance(current, list):  # comma- or space-separated (NGVM_RELAY_HOSTS)
        return [x for x in re.split(r"[,;\s]+", raw) if x]
    return raw


def _fill(obj: Any, data: dict[str, Any], section: str) -> None:
    # v0.34.1: only the declared fields; hasattr also let `__class__` or a method name through.
    declared = {f.name for f in fields(obj)}
    for key, value in (data or {}).items():
        if key not in declared:
            raise ValueError(f"settings: unknown key {section}.{key}")
        setattr(obj, key, value)


# --- v0.34.1: the values, checked when the settings are read ------------------------------------
# A service refuses to start on a value it cannot use safely; the message names the setting (and
# its variable), never the value, which may be a secret or a URL with credentials.

PUBLIC_SOURCE_URLS = ("cve_record_url", "delta_log_url", "kev_url", "epss_url", "certfr_url", "redhat_url", "osv_url")
INTERNAL_SUFFIXES = (".svc", ".cluster.local", ".local", ".lan", ".internal", ".intra", ".home.arpa", ".localhost")
_HOST = re.compile(
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*"
)
FAMILY_VALUES = ("", "qwen3", "gemma", "gpt-oss", "mistral", "generic")
REASONING_VALUES = ("", "off", "low", "medium", "high")
THINKING_VALUES = ("", "on", "off")
# (section, key): (minimum, maximum); None = no bound
BOUNDS: dict[tuple[str, str], tuple[float | None, float | None]] = {
    ("sources", "timeout_seconds"): (1, 3600),
    ("sources", "cve_cache_hours"): (0, None),
    ("sources", "feed_cache_hours"): (0, None),
    ("sources", "fetch_workers"): (1, 64),
    ("sources", "gti_cache_hours"): (0, None),
    ("sources", "gti_workers"): (1, 64),
    ("sources", "gti_max_calls"): (0, None),
    ("sources", "gti_daily_calls"): (0, None),
    ("sources", "gti_missing_hours"): (0, None),
    ("sources", "packages_cache_hours"): (0, None),
    ("llm", "timeout_seconds"): (1, 3600),
    ("llm", "max_retries"): (0, 10),
    ("llm", "max_calls"): (0, None),
    ("llm", "max_consecutive_errors"): (1, 1000),
    ("llm", "max_timeouts"): (0, 1000),
    ("llm", "parallel"): (1, 64),
    ("llm", "cache_days"): (0, None),
}
_VARIABLES = {v: k for k, v in _ENV_OVERRIDES.items()}


def _name(section: str, key: str) -> str:
    var = _VARIABLES.get((section, key))
    return f"{section}.{key}" + (f" (NGVM_{var})" if var else "")


def _internal(host: str, allowed: tuple[str, ...]) -> bool:
    """A host reached without leaving the client's or the cluster's network: a loopback or private
    address, a single-label name, a `<service>.<namespace>` name, an internal suffix, or one of
    `NGVM_HTTP_ALLOWED_HOSTS`."""
    import ipaddress

    host = host.strip("[]").lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) == 1 or host.endswith(INTERNAL_SUFFIXES + allowed):
        return True
    # `<service>.<namespace>`: a namespace is not a top-level domain (it has a dash or a digit)
    return len(labels) == 2 and bool(re.search(r"[-0-9]", labels[1]))


def _check_url(value: str, name: str, internal_http: bool, allowed: tuple[str, ...]) -> None:
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        _ = parts.port
    except ValueError as exc:
        raise ValueError(f"settings: {name} is not a valid URL") from exc
    if parts.scheme not in ("https", "http") or not host:
        raise ValueError(f"settings: {name} must be an https URL with a host")
    if parts.username or parts.password:
        raise ValueError(f"settings: {name} must not carry credentials (use the token or key file)")
    if parts.scheme == "http" and not (internal_http and _internal(host, allowed)):
        where = "an internal host" if internal_http else "nothing"
        raise ValueError(
            f"settings: {name} must use https (http is accepted for {where}; "
            "an internal domain of the client goes in NGVM_HTTP_ALLOWED_HOSTS)"
        )


def validate(settings: Settings, environ: Mapping[str, str] | None = None) -> None:
    """Refuse values a service cannot use safely (v0.34.1): URLs (https, or http to an internal host
    for the LLM, the shared service and the relay; never credentials), closed choices, bounds,
    the relay's host names."""
    allowed = tuple(
        "." + h.strip().lstrip(".").lower()
        for h in re.split(r"[,;\s]+", env("HTTP_ALLOWED_HOSTS", "", environ))
        if h.strip()
    )
    src, llm = settings.sources, settings.llm
    for key in PUBLIC_SOURCE_URLS:
        value = str(getattr(src, key) or "")
        _check_url(value.replace("{", "").replace("}", ""), _name("sources", key), True, allowed)
    _check_url(str(src.gti_url), _name("sources", "gti_url"), False, allowed)  # carries the API key
    for key in ("intel_url", "relay_url"):
        if getattr(src, key):
            _check_url(str(getattr(src, key)), _name("sources", key), True, allowed)
    urls = llm.base_urls
    if llm.enabled and not urls:
        raise ValueError(f"settings: {_name('llm', 'base_url')} is empty while the LLM is enabled")
    for url in urls:
        _check_url(url, _name("llm", "base_url"), True, allowed)
    for host in src.relay_hosts or []:
        if not _HOST.fullmatch(str(host)):
            raise ValueError(f"settings: {_name('sources', 'relay_hosts')}: {host!r} is not a host name")
    for value, choices, section, key in (
        (src.gti_scope, ("all", "radar"), "sources", "gti_scope"),
        (llm.family, FAMILY_VALUES, "llm", "family"),
        (llm.reasoning, REASONING_VALUES, "llm", "reasoning"),
        (llm.thinking, THINKING_VALUES, "llm", "thinking"),
    ):
        if value not in choices:
            names = [c or '""' for c in choices]
            shown = ", ".join(names[:-1]) + " or " + names[-1]
            raise ValueError(f"settings: {_name(section, key)}: one of {shown}, not {value!r}")
    for (section, key), (low, high) in BOUNDS.items():
        value = getattr(getattr(settings, section), key)
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ValueError(f"settings: {_name(section, key)} must be a number")
        if (low is not None and value < low) or (high is not None and value > high):
            span = f"between {low} and {high}" if high is not None else f"{low} or more"
            raise ValueError(f"settings: {_name(section, key)} must be {span}")
    if not 0 <= settings.fuzzy_threshold <= 1:
        raise ValueError("settings: fuzzy_threshold must be between 0 and 1")
    for section, obj in (("sources", src), ("llm", llm)):
        for f in fields(obj):
            if f.name.endswith(("_file", "_dir")) and any(c in str(getattr(obj, f.name)) for c in "\n\r\0"):
                raise ValueError(f"settings: {_name(section, f.name)} is not a path")


def load_settings(path: str | Path | None = None) -> Settings:
    settings = Settings()
    data: dict[str, Any] = {}
    if path:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    llm = dict(data.get("llm") or {})
    tasks = llm.pop("tasks", {}) or {}
    _fill(settings.sources, data.get("sources") or {}, "sources")
    _fill(settings.llm, llm, "llm")
    _fill(settings.llm, tasks, "llm.tasks")
    settings.policy = dict(data.get("policy") or {})
    if "fuzzy_threshold" in data:
        settings.fuzzy_threshold = float(data["fuzzy_threshold"])

    for suffix, (section, key) in _ENV_OVERRIDES.items():
        for prefix in ENV_PREFIXES:
            if prefix + suffix in os.environ:
                if prefix in LEGACY_PREFIXES:
                    _legacy_warning(prefix + suffix, "NGVM_" + suffix)
                target = getattr(settings, section)
                try:
                    value = _coerce(getattr(target, key), os.environ[prefix + suffix])
                except ValueError as exc:  # v0.34.1: the variable named, not a bare exception
                    raise ValueError(f"settings: {prefix + suffix} is not a valid {key} value") from exc
                setattr(target, key, value)
                break
    validate(settings)
    return settings


def describe_llm(settings: Settings) -> str:
    """One log line saying which LLM configuration a job actually received (never the key)."""
    llm = settings.llm
    if not llm.enabled:
        return "LLM: disabled"
    key = "set" if llm.api_key else "not set"
    from .llm.families import family_of, reasoning_of

    level = reasoning_of(llm.reasoning, llm.thinking)
    extra = f", family {family_of(llm.model, llm.family)}" + (f", reasoning {level}" if level else "")
    extra += f", cache {llm.cache_file}" if llm.cache_file else ""
    return f"LLM: enabled, base_url={', '.join(llm.base_urls)}, model={llm.model}, api key {key}{extra}"


def describe_intel(settings: Settings) -> str:
    """One log line on the shared intelligence service (D17), never its token."""
    src = settings.sources
    if not src.intel_url:
        return "intel: the sources directly (no shared service)"
    has = (src.intel_token_file and Path(src.intel_token_file).is_file()) or env("INTEL_TOKEN")
    token = "set" if has else "NOT SET"
    return f"intel: shared service {src.intel_url}, token {token}"


def describe_relay(settings: Settings) -> str:
    """One log line on the relay of the public sources (v0.23.4), never its token."""
    src = settings.sources
    if not src.relay_url:
        return "relay: none (the public sources directly)"
    token = "set" if src.relay_token() else "NOT SET"
    return f"relay: {src.relay_url} for {', '.join(src.relay_hosts) or 'no host'}, token {token}"


def gti_lookups(src: Any) -> bool:
    """GTI is asked about CVEs and technologies (v0.29.2): enabled, and not for the radar alone."""
    return bool(getattr(src, "gti_enabled", False)) and getattr(src, "gti_scope", "all") != "radar"


def describe_gti(settings: Settings) -> str:
    """One log line on the Google Threat Intelligence configuration (never the key)."""
    src = settings.sources
    if not src.gti_enabled:
        return "GTI: disabled"
    key = "set" if src.gti_api_key else f"NOT SET ({src.gti_api_key_env})"
    daily = f"{src.gti_daily_calls} a day (UTC)" if src.gti_daily_calls > 0 else "no daily cap"
    if src.gti_scope == "radar":
        scope = "enabled for the radar's search only (NGVM_GTI_SCOPE=radar)"
        return f"GTI: {scope}, url={src.gti_url}, api key {key}, {daily}"
    return (
        f"GTI: enabled, url={src.gti_url}, api key {key}, max {src.gti_max_calls} lookups per request, "
        f"{daily}, answers cached {src.gti_cache_hours:g} h, unknown CVEs {src.gti_missing_hours:g} h"
    )
