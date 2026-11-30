# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Attack paths read from a source (`paths`, v0.32.0, LLD vulnerability-detection §3.16).

The exposure path answers "how is this vulnerable asset reached" (inbound, network, SSVC Exposure).
An attack path answers another question: "once this asset is taken, where does the attacker go" —
several steps, through identities and rights as much as networks. NGVM computes the network pivots
itself (pillar 3: from an `open` asset, zone to zone along the flows, to the critical assets); this
connector adds the paths a tool already found:

  input: files        the newest JSON file of a folder, NGVM's format:
                        {"paths": [{"name": "...", "score": 9.1, "nodes": ["web01", "10.0.2.20", "dc01"]}]}
                      the nodes in order, from the way in to the target (names, FQDNs, addresses)
  input: tenable-apa  Tenable One's Attack Path Analysis: POST <url>/api/v1/t1/apa/top-attack-paths/search
                      (the top paths to the critical assets; the "Tenable One Advanced" licence)
  input: bloodhound   BloodHound CE (Active Directory, Entra ID): POST /api/v2/login, then a read-only
                      Cypher query (POST /api/v2/graphs/cypher), by default the shortest paths from a
                      computer to the Tier Zero; the computers on each path are its hosts

Each host on a path becomes an observation of source `paths` (not a scan) carrying the path in its
attribute `attack_paths`: name, its role (entry, pivot, target), its position and length, the
target, the score, the tool. Pillar 3 keeps them on the asset (`Asset.attack_paths`); a finding on
an entry or a pivot with an exploit is a reason to review, and, when the profile says so
(`attack_paths: {raise_mission: true}`), its asset counts as essential. Never the Exposure decision.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from ngvm import tls
from ngvm.io import Detection, now
from ngvm.models import AssetObservation

from .tabular import TabularError, latest, read_rows

SOURCE = "paths"
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
FQDN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9][A-Za-z0-9-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62}$")
WRITES = re.compile(r"\b(CREATE|MERGE|SET|DELETE|DETACH|REMOVE|DROP|LOAD\s+CSV|CALL\s+apoc)\b", re.I)
BLOODHOUND_QUERY = (
    "MATCH p=shortestPath((c:Computer)-[:AdminTo|HasSession|MemberOf|CanRDP|CanPSRemote|ExecuteDCOM|"
    "AllowedToDelegate|GenericAll|GenericWrite|Owns|WriteDacl|WriteOwner|AddMember|ForceChangePassword*1..6]->"
    "(t:Base)) WHERE coalesce(t.system_tags, '') CONTAINS 'admin_tier_0' AND c <> t RETURN p LIMIT 500"
)
MAX_PATHS = 500


class PathsError(RuntimeError):
    pass


@dataclass
class PathsConfig:
    input: str = "files"
    folder: str = ""
    url: str = ""
    access_key_file: str = ""  # tenable-apa
    secret_key_file: str = ""
    user: str = ""  # bloodhound
    secret_file: str = ""
    query: str = BLOODHOUND_QUERY
    observer: str = ""
    ca_file: str | None = None
    timeout_seconds: float = 120.0

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "paths") -> PathsConfig:
        unknown = set(data) - set(cls.__dataclass_fields__) - {"name", "type"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        kind = str(data.get("input") or "files")
        need = {"files": ("folder",), "tenable-apa": ("access_key_file", "secret_key_file"),
                "bloodhound": ("url", "user", "secret_file")}  # fmt: skip
        if kind not in need:
            raise ValueError(f"{where}: `input` is files, tenable-apa or bloodhound")
        missing = [k for k in need[kind] if not data.get(k)]
        if missing:
            raise ValueError(f"{where}: `{missing[0]}` is required for {kind}")
        url = str(data.get("url") or ("https://cloud.tenable.com" if kind == "tenable-apa" else "")).rstrip("/")
        if url and not url.startswith("https://"):
            raise ValueError(f"{where}: `url` must be an https URL")
        query = str(data.get("query") or BLOODHOUND_QUERY)
        if WRITES.search(query):
            raise ValueError(f"{where}: `query` must only read (no CREATE, MERGE, SET, DELETE, REMOVE, DROP)")
        names = {"files": "file", "tenable-apa": "Tenable One APA", "bloodhound": "BloodHound CE"}
        return cls(
            input=kind, folder=str(data.get("folder") or ""), url=url,
            access_key_file=str(data.get("access_key_file") or ""),
            secret_key_file=str(data.get("secret_key_file") or ""),
            user=str(data.get("user") or ""), secret_file=str(data.get("secret_file") or ""), query=query,
            observer=str(data.get("observer") or names[kind]), ca_file=data.get("ca_file"),
            timeout_seconds=float(data.get("timeout_seconds", 120)),
        )  # fmt: skip


@dataclass
class Path_:
    name: str
    nodes: list[str]
    score: str = ""


def _read(path: str) -> str:
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise PathsError(f"{path}: {exc}") from exc
    if not value:
        raise PathsError(f"{path} is empty")
    return value


def _node_name(node: Any) -> str:
    if isinstance(node, dict):
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        for key in ("fqdn", "hostname", "name", "asset_name", "label", "ip", "ipv4", "ip_address"):
            value = node.get(key) or props.get(key)
            if value:
                return str(value[0] if isinstance(value, list) else value)
        return ""
    return str(node or "")


# -- the inputs ----------------------------------------------------------------------------------------
def from_rows(rows: list[dict[str, Any]]) -> list[Path_]:
    out = []
    for i, r in enumerate(rows):
        nodes = r.get("nodes") or r.get("path") or r.get("steps") or r.get("vertices") or []
        names = [n for n in (_node_name(x) for x in nodes) if n] if isinstance(nodes, list) else []
        if len(names) >= 2:
            score = r.get("score") or r.get("priority") or r.get("path_priority") or r.get("risk") or ""
            out.append(Path_(str(r.get("name") or r.get("title") or r.get("id") or f"path {i + 1}"), names, str(score)))
    return out


def _client(cfg: PathsConfig, transport: httpx.BaseTransport | None, hooks: dict | None) -> httpx.Client:
    return httpx.Client(timeout=cfg.timeout_seconds, verify=tls.verify(cfg.ca_file), transport=transport,
                        event_hooks=hooks)  # fmt: skip


def tenable_apa(cfg: PathsConfig, transport: httpx.BaseTransport | None = None,
                hooks: dict | None = None) -> list[Path_]:  # fmt: skip
    keys = f"accessKey={_read(cfg.access_key_file)};secretKey={_read(cfg.secret_key_file)};"
    with _client(cfg, transport, hooks) as http:
        try:
            r = http.post(f"{cfg.url}/api/v1/t1/apa/top-attack-paths/search", json={"limit": MAX_PATHS},
                          headers={"X-ApiKeys": keys, "Accept": "application/json"})  # fmt: skip
        except httpx.HTTPError as exc:
            raise PathsError(f"Tenable One not reached: {exc}") from exc
    if r.status_code in (401, 403):
        raise PathsError(f"Tenable One refused the keys ({r.status_code}): APA needs the Tenable One Advanced licence")
    if r.status_code >= 400:
        raise PathsError(f"Tenable One answered {r.status_code} to the attack paths' search")
    data = r.json()
    rows = (
        data
        if isinstance(data, list)
        else next(
            (data[k] for k in ("data", "attack_paths", "paths", "items", "results") if isinstance(data.get(k), list)),
            [],
        )
    )
    return from_rows([x for x in rows if isinstance(x, dict)])


def bloodhound(cfg: PathsConfig, transport: httpx.BaseTransport | None = None,
               hooks: dict | None = None) -> list[Path_]:  # fmt: skip
    with _client(cfg, transport, hooks) as http:
        try:
            login = {"login_method": "secret", "username": cfg.user, "secret": _read(cfg.secret_file)}
            r = http.post(f"{cfg.url}/api/v2/login", json=login)
            if r.status_code >= 400:
                raise PathsError(f"BloodHound refused the sign-in of {cfg.user} ({r.status_code})")
            token = str(((r.json() or {}).get("data") or {}).get("session_token") or "")
            if not token:
                raise PathsError("BloodHound: no session_token in the answer")
            r = http.post(f"{cfg.url}/api/v2/graphs/cypher", json={"query": cfg.query, "include_properties": True},
                          headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})  # fmt: skip
        except httpx.HTTPError as exc:
            raise PathsError(f"BloodHound not reached: {exc}") from exc
    if r.status_code == 404:
        return []  # no path found
    if r.status_code >= 400:
        raise PathsError(f"BloodHound answered {r.status_code} to the Cypher query")
    return paths_of_graph((r.json() or {}).get("data") or {})


def paths_of_graph(data: dict[str, Any]) -> list[Path_]:
    """BloodHound's answer (nodes by id, edges) as paths: for each computer, the shortest way to a
    Tier Zero node; the computers on it, then the target, are its nodes."""
    nodes = data.get("nodes") or {}
    if isinstance(nodes, list):
        nodes = {str(n.get("id") or n.get("objectId") or i): n for i, n in enumerate(nodes)}
    out_edges: dict[str, list[str]] = {}
    for e in data.get("edges") or []:
        out_edges.setdefault(str(e.get("source")), []).append(str(e.get("target")))

    def kind(nid: str) -> str:
        n = nodes.get(nid) or {}
        kinds = n.get("kinds") or [n.get("kind") or n.get("label") or ""]
        return "Computer" if "Computer" in kinds else str(kinds[0] if kinds else "")

    def tier_zero(nid: str) -> bool:
        props = (nodes.get(nid) or {}).get("properties") or {}
        return "admin_tier_0" in str(props.get("system_tags") or "") or bool(props.get("isTierZero"))

    paths: list[Path_] = []
    for start in sorted(n for n in nodes if kind(n) == "Computer" and not tier_zero(n)):
        prev: dict[str, str | None] = {start: None}
        queue, goal = deque([start]), None
        while queue and goal is None:
            cur = queue.popleft()
            for nxt in out_edges.get(cur, []):
                if nxt not in prev:
                    prev[nxt] = cur
                    if tier_zero(nxt):
                        goal = nxt
                        break
                    queue.append(nxt)
        if goal is None:
            continue
        chain, cur = [], goal
        while cur is not None:
            chain.append(cur)
            cur = prev[cur]
        chain.reverse()
        hosts = [_node_name(nodes[n]) for n in chain[:-1] if kind(n) == "Computer"]
        target = _node_name(nodes[goal])
        if hosts and target:
            paths.append(Path_(f"{hosts[0]} to {target}", [*hosts, target], ""))
        if len(paths) >= MAX_PATHS:
            break
    return paths


# -- the paths as observations ---------------------------------------------------------------------------
def _identifiers(name: str) -> dict[str, Any]:
    value = name.strip().lower().split("@")[0] if "@" in name and "." in name.split("@")[-1] else name.strip().lower()
    try:
        return {"ips": [str(ipaddress.ip_address(value))]}
    except ValueError:
        pass
    if FQDN.match(value):
        return {"fqdn": value, "hostname": value.split(".")[0]}
    if HOSTNAME.match(value.rstrip("$")):
        return {"hostname": value.rstrip("$")}
    return {}


def observations(paths: list[Path_], cfg: PathsConfig, observed_at: str) -> tuple[list[AssetObservation], dict]:
    by_ref: dict[str, tuple[AssetObservation, list[dict[str, Any]]]] = {}
    skipped: dict[str, int] = {}
    for p in paths[:MAX_PATHS]:
        n = len(p.nodes)
        for i, node in enumerate(p.nodes):
            ids = _identifiers(node)
            if not ids:
                skipped["node not a host"] = skipped.get("node not a host", 0) + 1
                continue
            role = "entry" if i == 0 else "target" if i == n - 1 else "pivot"
            entry = {"name": p.name, "role": role, "position": i + 1, "length": n, "target": p.nodes[-1],
                     "entry": p.nodes[0], "score": p.score, "source": cfg.observer}  # fmt: skip
            ref = f"path-node:{ids.get('fqdn') or ids.get('hostname') or ids['ips'][0]}"
            if ref not in by_ref:
                obs = AssetObservation(ref=ref, kind="host", source=SOURCE, observed_at=observed_at,
                                       name=ids.get("hostname") or ids["ips"][0], description="", identifiers=ids,
                                       attributes={}, os=None)  # fmt: skip
                by_ref[ref] = (obs, [])
            by_ref[ref][1].append(entry)
    out = []
    for ref in sorted(by_ref):
        obs, entries = by_ref[ref]
        obs.attributes["attack_paths"] = json.dumps(entries[:20], ensure_ascii=False)
        out.append(obs)
    return out, skipped


def fetch(cfg: PathsConfig, tenant: str, transport: httpx.BaseTransport | None = None, log=print,
          hooks: dict | None = None) -> Detection:  # fmt: skip
    observed_at = now()
    if cfg.input == "files":
        path = latest(Path(cfg.folder))
        if path is None:
            log(f"paths: no file in {cfg.folder}: nothing read")
            return Detection(tenant, SOURCE, [], [], skipped={"no file": 1})
        try:
            found = from_rows(read_rows(path))
        except (OSError, TabularError) as exc:
            raise PathsError(str(exc)) from exc
    elif cfg.input == "tenable-apa":
        found = tenable_apa(cfg, transport, hooks)
    else:
        found = bloodhound(cfg, transport, hooks)
    obs, skipped = observations(found, cfg, observed_at)
    log(f"paths ({cfg.observer}): {len(found)} attack paths, {len(obs)} hosts on them")
    return Detection(tenant, SOURCE, obs, [], skipped=skipped)
