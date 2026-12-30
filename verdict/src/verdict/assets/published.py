# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The `published` entries of the profile against what is seen from the internet: whose face an external
host is, and, since v0.39.1, port by port.

One public address often stands for several machines: 443 goes to the reverse proxy, 1972 to the router. An
external host named by an entry with a port is cut in parts before the assets are built: what was seen on
the port of an entry goes to its asset; the rest goes to the entry of that address without a port when there
is one, else it stays an address on the internet that no entry names (the gap `unlisted`)."""

from __future__ import annotations

import re
from dataclasses import replace

from ngvm.io import Detection
from ngvm.models import AssetObservation, ClientProfile, Finding, FindingObservation, PublishedEndpoint

EXTERNAL = "external-scan"
EASM = "easm"
# The sources that see the client from the internet (v0.32.0): their observations rank as the
# external scan's, raise only towards open, and a host they see that no internal source knows is a gap.
EXTERNAL_OBSERVERS = frozenset({EXTERNAL, EASM})
PORT = re.compile(r"^\s*(\d{1,5})/(?:tcp|udp)\b", re.I)
MARK = "published"  # in the identifiers of a part: the endpoint it belongs to, "" for none


def _named(o: AssetObservation, published: list[PublishedEndpoint]) -> list[PublishedEndpoint]:
    ids = o.identifiers
    seen = {str(ids[k]).lower() for k in ("fqdn", "hostname") if ids.get(k)} | {ip.lower() for ip in ids.get("ips", [])}
    return [p for p in published if p.host in seen]


def endpoint_of(o: AssetObservation, published: list[PublishedEndpoint]) -> PublishedEndpoint | None:
    """The `published` entry whose endpoint is this external host (name or address), or this part of it."""
    if o.source not in EXTERNAL_OBSERVERS:
        return None
    named = _named(o, published)
    if MARK in o.identifiers:
        return next((p for p in named if p.endpoint == o.identifiers[MARK]), None)
    return next(iter(named), None)


def port_of(text: str) -> int | None:
    """443 for `443/tcp` or a label that starts with it (OpenVAS: `443/tcp · <test>`), None otherwise."""
    m = PORT.match(text or "")
    return int(m.group(1)) if m else None


def split_by_port(detections: list[Detection], profile: ClientProfile) -> list[Detection]:
    """The detections with each external host cut by the ports of its `published` entries. A host whose
    entries name no port, or seen without any port, is left as it is."""
    if not any(p.port for p in profile.published):
        return detections
    return [_split(d, profile.published) for d in detections]


def _split(d: Detection, published: list[PublishedEndpoint]) -> Detection:
    parts: dict[str, dict[int | None, str]] = {}  # ref -> port (None: the rest) -> ref of its part
    observations: list[AssetObservation] = []
    seen_on: dict[str, set[int]] = {}
    for f in d.findings:
        seen_on.setdefault(f.asset_ref, set()).update(p for p in map(_port, f.observations) if p)
    for o in d.observations:
        named = _named(o, published) if o.source in EXTERNAL_OBSERVERS else []
        ports = {p for s in o.services or [] if (p := port_of(s.get("port", "")))} | seen_on.get(o.ref, set())
        if not ports or not any(p.port for p in named):
            observations.append(o)
            continue
        by_port = {p.port: p for p in reversed(named) if p.port in ports}  # the first entry of a port wins
        whole = next((p for p in named if p.port is None), None)
        loose = [f for f in d.findings if f.asset_ref == o.ref and any(_port(x) is None for x in f.observations)]
        rest = ports - set(by_port)
        # what names no port ("general/tcp") follows the rest; alone, it is said of the first entry seen
        first = next((p for p in named if p.port in by_port), None)
        where: dict[int | None, str] = {}
        for port, entry in sorted(by_port.items()):
            where[port] = _ref(o, entry.endpoint)
            observations.append(_part(o, entry.endpoint, {port}))
        if whole is not None or rest or (loose and first is None):
            endpoint = whole.endpoint if whole else ""
            where[None] = _ref(o, endpoint)
            observations.append(_part(o, endpoint, rest))
        elif first is not None:
            where[None] = where[first.port]
        parts[o.ref] = where
    return replace(d, observations=observations, findings=[p for f in d.findings for p in _findings(f, parts)])


def _port(x: FindingObservation) -> int | None:
    return port_of(x.package)


def _ref(o: AssetObservation, endpoint: str) -> str:
    return f"{o.ref}#{endpoint}" if endpoint else o.ref


def _part(o: AssetObservation, endpoint: str, ports: set[int]) -> AssetObservation:
    services = None if o.services is None else [s for s in o.services if port_of(s.get("port", "")) in ports]
    return replace(o, ref=_ref(o, endpoint), identifiers={**o.identifiers, MARK: endpoint}, services=services)


def _findings(f: Finding, parts: dict[str, dict[int | None, str]]) -> list[Finding]:
    where = parts.get(f.asset_ref)
    if where is None:
        return [f]
    out: dict[str, list[FindingObservation]] = {}
    for x in f.observations:
        out.setdefault(where.get(_port(x), where[None]), []).append(x)
    return [
        replace(f, id=Finding.make_id(f.client_id, ref, f.cve_id), asset_ref=ref, observations=seen)
        for ref, seen in out.items()
    ]
