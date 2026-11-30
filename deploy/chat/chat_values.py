#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Values of the conversational search for the chart, written by the job deploy-k8s (stdlib only).

Reads the tenant project's variables from the environment and writes a values file (JSON, which
Helm reads as YAML): the host, the ingress, the LLM endpoints and where they are for the
NetworkPolicy. Endpoints given by name are resolved here, in the job, to their addresses.

    NGVM_CHAT_HOST                  host of the chat (required to deploy it)
    NGVM_LLM_BASE_URL, NGVM_LLM_MODEL   the tenant's approved endpoints (comma-separated) and model
    NGVM_CHAT_LLM_EGRESS            optional: `cidr:port,...`, instead of resolving the endpoints
    NGVM_LLM_CLIENT_CERT            optional: the endpoint is behind mutual TLS, the chat goes through
                                    the gateway that presents this certificate (v0.23.14)
    NGVM_CHAT_ALLOW                 optional: the analysts' networks (CIDR, comma-separated)
    NGVM_CHAT_ADMIN_EMAIL           optional: login of the first admin
    NGVM_CHAT_RETENTION_DAYS        optional: chats unchanged for longer are deleted (default 30, 0: kept)
    NGVM_CHAT_MAX_CHARS             optional: longest tool answer, characters of JSON (default 8000, about
                                    2,000 tokens; 4000 for a model with a 16k context)
    NGVM_CHAT_TOOLS                 optional: the tools offered, `core` (the dozen of the daily questions,
                                    for a model of a 16k context) or names comma-separated (v0.27.4)
    NGVM_CHAT_FORWARD_USER_INFO     optional: false keeps the user out of the headers Open WebUI sends to
                                    the tools and the LLM (default true, v0.23.11)
    NGVM_CHAT_INGRESS_CONTROLLER, NGVM_CHAT_INGRESS_CLASS, NGVM_CHAT_TLS_SECRET,
    NGVM_CHAT_CLUSTER_ISSUER        optional; default to the NGVM_INTAKE_* ones

NGVM in Teams through Copilot Studio (v0.34.0, docs/copilot.md), on the chat's tool server:

    NGVM_COPILOT_HOST               host the on-premises data gateway reaches (one for every tenant)
    NGVM_ENTRA_TENANT_ID            the Entra tenant (GUID)
    NGVM_COPILOT_AUDIENCE           NGVM's API: api://… and/or its client id, comma-separated
    NGVM_COPILOT_GROUPS             object ids of the Entra groups allowed for this tenant, or
    NGVM_COPILOT_ROLES              the app roles allowed for it (NGVM.Reader.<tenant>)
    NGVM_COPILOT_PROXY              optional: the proxy towards login.microsoftonline.com (http://…:3128)
    NGVM_COPILOT_EGRESS             optional: `cidr:port,...` the tool server may reach for Entra's keys;
                                    default: the proxy's address, else 0.0.0.0/0:443
    NGVM_COPILOT_ALLOW              optional: the gateway's networks (CIDR), the only sources let in
    NGVM_COPILOT_TOOLS              optional: core or tool names; default every reading tool
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import sys
from urllib.parse import urlsplit


def _list(value: str) -> list[str]:
    return [v.strip() for v in re.split(r"[,;\s]+", value or "") if v.strip()]


def egress_of(endpoints: list[str], explicit: str = "") -> list[dict]:
    if explicit:
        out = []
        for item in _list(explicit):
            cidr, _, port = item.rpartition(":")
            ipaddress.ip_network(cidr, strict=False)
            out.append({"cidr": cidr, "port": int(port)})
        return out
    out, seen = [], set()
    for url in endpoints:
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"{url}: not an http(s) URL")
        port = u.port or (443 if u.scheme == "https" else 80)
        try:
            addresses = [str(ipaddress.ip_address(u.hostname))]
        except ValueError:
            addresses = sorted({ai[4][0] for ai in socket.getaddrinfo(u.hostname, port, proto=socket.IPPROTO_TCP)})
        for a in addresses:
            cidr = f"{a}/{32 if ':' not in a else 128}"
            if (cidr, port) not in seen:
                seen.add((cidr, port))
                out.append({"cidr": cidr, "port": port})
    return out


def values(env: dict[str, str]) -> dict:
    endpoints = [u.rstrip("/") for u in _list(env.get("NGVM_LLM_BASE_URL", ""))]
    model = env.get("NGVM_LLM_MODEL", "")
    if not endpoints or not model:
        raise ValueError("the chat needs the tenant's LLM: NGVM_LLM_BASE_URL and NGVM_LLM_MODEL")
    ingress = {
        "controller": env.get("NGVM_CHAT_INGRESS_CONTROLLER") or env.get("NGVM_INTAKE_INGRESS_CONTROLLER") or "nginx",
        "className": env.get("NGVM_CHAT_INGRESS_CLASS") or env.get("NGVM_INTAKE_INGRESS_CLASS") or "",
        "tlsSecret": env.get("NGVM_CHAT_TLS_SECRET", ""),
        "clusterIssuer": env.get("NGVM_CHAT_CLUSTER_ISSUER") or env.get("NGVM_INTAKE_CLUSTER_ISSUER") or "",
        "allowFrom": _list(env.get("NGVM_CHAT_ALLOW", "")),
    }
    for cidr in ingress["allowFrom"]:
        ipaddress.ip_network(cidr, strict=False)
    chat = {
        "enabled": True,
        "host": env["NGVM_CHAT_HOST"],
        "llm": {
            "endpoints": endpoints,
            "model": model,
            "egress": egress_of(endpoints, env.get("NGVM_CHAT_LLM_EGRESS", "")),
            "clientCert": bool(env.get("NGVM_LLM_CLIENT_CERT", "").strip()),
        },
        "ingress": ingress,
    }
    if env.get("NGVM_CHAT_ADMIN_EMAIL"):
        chat["adminEmail"] = env["NGVM_CHAT_ADMIN_EMAIL"]
    if env.get("NGVM_CHAT_RETENTION_DAYS", "").strip():
        days = int(env["NGVM_CHAT_RETENTION_DAYS"])
        if days < 0:
            raise ValueError("NGVM_CHAT_RETENTION_DAYS: 0 (keep) or a number of days")
        chat["retentionDays"] = days
    if env.get("NGVM_CHAT_MAX_CHARS", "").strip():
        chars = int(env["NGVM_CHAT_MAX_CHARS"])
        if not 1000 <= chars <= 100000:
            raise ValueError("NGVM_CHAT_MAX_CHARS: 1000 to 100000 characters")
        chat["maxChars"] = chars
    tools = _list(env.get("NGVM_CHAT_TOOLS", ""))
    if tools:
        bad = [t for t in tools if not re.fullmatch(r"[a-z][a-z_]{2,40}", t)]
        if bad:
            raise ValueError(f"NGVM_CHAT_TOOLS: core, all, or tool names (get_cve, ...), not {bad[0]!r}")
        chat["offeredTools"] = ",".join(tools)  # the names are checked by the tool server, which knows them
    forward = env.get("NGVM_CHAT_FORWARD_USER_INFO", "").strip().lower()
    if forward:
        if forward not in ("true", "false"):
            raise ValueError("NGVM_CHAT_FORWARD_USER_INFO: true or false")
        chat["forwardUserInfo"] = forward == "true"
    out = {"chat": chat}
    if env.get("NGVM_COPILOT_HOST", "").strip():
        out["copilot"] = copilot(env)
    return out


def copilot(env: dict[str, str]) -> dict:
    """The values of Copilot (v0.34.0); refused without the Entra tenant, the audience and who is allowed."""
    tid = env.get("NGVM_ENTRA_TENANT_ID", "").strip()
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", tid):
        raise ValueError("NGVM_ENTRA_TENANT_ID: the Entra tenant id (a GUID)")
    audience = _list(env.get("NGVM_COPILOT_AUDIENCE", ""))
    groups, roles = _list(env.get("NGVM_COPILOT_GROUPS", "")), _list(env.get("NGVM_COPILOT_ROLES", ""))
    if not audience:
        raise ValueError("NGVM_COPILOT_AUDIENCE: NGVM's API (api://ngvm and/or its client id)")
    if not groups and not roles:
        raise ValueError("NGVM_COPILOT_GROUPS or NGVM_COPILOT_ROLES: who is allowed for this tenant")
    proxy = env.get("NGVM_COPILOT_PROXY", "").strip()
    if env.get("NGVM_COPILOT_EGRESS", "").strip():
        egress = egress_of([], env["NGVM_COPILOT_EGRESS"])
    elif proxy:
        egress = egress_of([proxy])
    else:
        egress = [{"cidr": "0.0.0.0/0", "port": 443}]
    for cidr in _list(env.get("NGVM_COPILOT_ALLOW", "")):
        ipaddress.ip_network(cidr, strict=False)
    tools = _list(env.get("NGVM_COPILOT_TOOLS", ""))
    if any(not re.fullmatch(r"[a-z][a-z_]{2,40}", t) for t in tools):
        raise ValueError("NGVM_COPILOT_TOOLS: core, all, or tool names")
    return {
        "enabled": True,
        "host": env["NGVM_COPILOT_HOST"].strip(),
        "entraTenantId": tid,
        "audience": ",".join(audience),
        "scope": env.get("NGVM_COPILOT_SCOPE", "").strip() or "NGVM.Read",
        "groups": ",".join(groups),
        "roles": ",".join(roles),
        "proxy": proxy,
        "egress": egress,
        "allowFrom": _list(env.get("NGVM_COPILOT_ALLOW", "")),
        "tools": ",".join(tools),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: chat_values.py OUT.json", file=sys.stderr)
        return 2
    try:
        v = values(dict(os.environ))
    except (ValueError, KeyError, OSError) as exc:
        print(f"chat: {exc}", file=sys.stderr)
        return 1
    with open(argv[0], "w", encoding="utf-8") as f:
        json.dump(v, f, indent=1)
    c = v["chat"]
    egress = ", ".join(f"{e['cidr']}:{e['port']}" for e in c["llm"]["egress"])
    print(
        f"chat: https://{c['host']}, model {c['llm']['model']} on {len(c['llm']['endpoints'])} endpoint(s), "
        f"egress {egress}"
    )
    if "copilot" in v:
        k = v["copilot"]
        who = f"{len(_list(k['groups']))} group(s), {len(_list(k['roles']))} role(s)"
        print(f"copilot: https://{k['host']}/t/<tenant>/, Entra {k['entraTenantId']}, {who}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
