#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""A development identity provider for a tenant without one (v0.23.15, docs/dev-idp.md).

A platform for development may get no client from the company's identity provider. With
NGVM_DEV_IDP_HOST, deploy-k8s runs a Keycloak in the namespace with a realm made here: the tenant's
client (its redirect URIs, PKCE, the groups claim), the three groups of NGVM and local accounts,
each with a temporary password to change at the first sign-in. The sign-in then uses it as it
would the company's (NGVM_OIDC_* are derived from it). Never for production: a banner says DEV on
its sign-in page, deploy-k8s warns at each deployment. Without NGVM_DEV_IDP_HOST: nothing.

    NGVM_DEV_IDP_HOST           host of the Keycloak, e.g. idp-dev.apps.example.org
    NGVM_DEV_IDP_USERS          accounts: `e-mail:group,...`, group readers | validators | admins
    NGVM_DEV_IDP_STORAGE_CLASS  optional: storage class of its volume (else the cluster's default)
    NGVM_CHAT_HOST, NGVM_ALERTS_HOST, NGVM_DISPATCH_HOST   the addresses its client accepts
    NGVM_CHAT_INGRESS_*, NGVM_CHAT_CLUSTER_ISSUER, NGVM_CHAT_TLS_SECRET   its ingress, as the chat's

Usage: dev_idp_values.py <tenant> <values.json> <oidc.env> [<sync.sh>]
Writes the chart's values (devIdp) and the NGVM_OIDC_* variables to export (no secret in either: the
passwords and the client's secret are keys of the Secret ngvm-tenant, read by Keycloak as ${...}).

v0.29.5: the realm is imported at the first start only, so an account added to NGVM_DEV_IDP_USERS
later was never created (found at work: "user_not_found"). The values carry a script (`devIdp.accounts`)
run after each deployment (kcadm, the admin's password from the environment): it creates the accounts
of the variable the realm lacks, with their temporary password and groups, leaves every existing
account as it is (its password, its groups, one made in the console), and lists the accounts of the
realm the variable does not name. No secret is in the script. <sync.sh>: the same script in a file.

v0.35.1: a Job of the chart runs it inside the cluster. deploy-k8s ran it through the GitLab agent
(`kubectl rollout status`, then `kubectl exec`), and three deployments of 2026-12-17 waited there for
six minutes and more, the release already installed and Keycloak ready.
With NGVM_DEV_IDP_PORTAL=true it also keeps the client `ngvm-portal`, for the sign-in to the Grafana
of the portal at NGVM_GRAFANA_URL (docs/dev-idp.md).
"""

from __future__ import annotations

import json
import re
import sys

REALM = "ngvm-dev"
PORTAL_CLIENT = "ngvm-portal"
GROUPS = {"readers": "ngvm-readers", "validators": "ngvm-validators", "admins": "ngvm-admins"}
# An admin of the chat also uses it and validates; a validator also reads.
MEMBERSHIP = {
    "readers": ["ngvm-readers"],
    "validators": ["ngvm-validators"],
    "admins": ["ngvm-validators", "ngvm-admins"],
}
EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
MAX_USERS = 20
GROUPS_MAPPER = {
    "name": "groups",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-group-membership-mapper",
    "consentRequired": False,
    "config": {
        "full.path": "false",
        "claim.name": "groups",
        "id.token.claim": "true",
        "access.token.claim": "true",
        "userinfo.token.claim": "true",
    },
}


def portal_host(env: dict[str, str]) -> str:
    """The host of the portal's Grafana, when this Keycloak signs its readers in (v0.35.1); else ""."""
    wanted = env.get("NGVM_DEV_IDP_PORTAL", "").strip().lower()
    if wanted in ("", "false"):
        return ""
    if wanted != "true":
        raise ValueError("NGVM_DEV_IDP_PORTAL: true or false")
    url = env.get("NGVM_GRAFANA_URL", "").strip().lower()
    host = url.removeprefix("https://").split("/", 1)[0]
    if not url.startswith("https://") or not HOST.match(host):
        raise ValueError("NGVM_DEV_IDP_PORTAL=true needs NGVM_GRAFANA_URL, the portal's Grafana: https://<host>")
    return host


def users_of(value: str) -> list[dict]:
    """`e-mail:group,...` as accounts, in the order given (the index names their password)."""
    out, seen = [], set()
    for item in (value or "").replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        email, _, group = item.rpartition(":")
        email, group = email.strip().lower(), group.strip().lower()
        if not EMAIL.match(email):
            raise ValueError(f"NGVM_DEV_IDP_USERS: {item!r}: e-mail:group expected")
        if group not in GROUPS:
            raise ValueError(f"NGVM_DEV_IDP_USERS: {email}: group {group!r}, readers, validators or admins")
        if email in seen:
            raise ValueError(f"NGVM_DEV_IDP_USERS: {email} twice")
        seen.add(email)
        out.append({"email": email, "group": group})
    if not out:
        raise ValueError("NGVM_DEV_IDP_USERS: at least one account, e.g. ana@example.org:admins")
    if len(out) > MAX_USERS:
        raise ValueError(f"NGVM_DEV_IDP_USERS: {MAX_USERS} accounts at most (a development provider)")
    return out


def first_name(email: str) -> str:
    """The first name of an account, in characters Keycloak accepts in a name. "(dev)" as a last name
    was refused (found in v0.35.1): an imported account stopped at its first sign-in on "Update
    Account Information", and one added later was never created, though said to be."""
    return re.sub(r"[^A-Za-z0-9._+-]", "", email.split("@")[0]) or "account"


def addresses(hosts: dict[str, str]) -> tuple[list[str], list[str], str]:
    """The redirect URIs, web origins and post-logout URIs of the tenant's client, from its hosts."""
    redirects = []
    if hosts.get("chat"):
        redirects.append(f"https://{hosts['chat']}/oauth/oidc/callback")
    for key in ("alerts", "dispatch"):
        if hosts.get(key):
            redirects.append(f"https://{hosts[key]}/oauth2/callback")
    origins = [f"https://{h}" for h in hosts.values() if h]
    logout = f"https://{hosts['chat']}/*" if hosts.get("chat") else ""
    return redirects, origins, logout


def realm(tenant: str, users: list[dict], hosts: dict[str, str]) -> dict:
    """The realm Keycloak imports at its first start (`${...}`: from its environment, the Secret)."""
    redirects, origins, logout = addresses(hosts)
    client = {
        "clientId": f"ngvm-{tenant}",
        "name": f"NGVM {tenant} (development)",
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": False,
        "clientAuthenticatorType": "client-secret",
        "secret": "${NGVM_DEV_IDP_CLIENT_SECRET}",
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": redirects,
        "webOrigins": origins,
        "attributes": {
            "pkce.code.challenge.method": "S256",
            "post.logout.redirect.uris": logout,
        },
        "protocolMappers": [GROUPS_MAPPER],
    }
    accounts = [
        {
            "username": u["email"],
            "email": u["email"],
            "emailVerified": True,  # oauth2-proxy refuses an unverified e-mail
            "enabled": True,
            "firstName": first_name(u["email"]),
            "lastName": "dev",
            "groups": [f"/{g}" for g in MEMBERSHIP[u["group"]]],
            "credentials": [{"type": "password", "value": "${NGVM_DEV_IDP_PW_" + str(i) + "}", "temporary": True}],
            "requiredActions": ["UPDATE_PASSWORD"],
        }
        for i, u in enumerate(users)
    ]
    return {
        "realm": REALM,
        "enabled": True,
        "displayName": "NGVM — DEVELOPMENT",
        "displayNameHtml": "<strong>NGVM — DEVELOPMENT identity provider</strong><br>not for production",
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "registrationAllowed": False,
        "resetPasswordAllowed": False,
        "rememberMe": False,
        "bruteForceProtected": True,
        "passwordPolicy": "length(12)",
        "groups": [{"name": g} for g in GROUPS.values()],
        "clients": [client],
        "users": accounts,
    }


def portal_lines(host: str) -> list[str]:
    """The client of the portal's Grafana: made when the realm lacks it, its address and its secret
    set again otherwise. The secret comes from the environment, never from the script."""
    client = {
        "clientId": PORTAL_CLIENT,
        "name": "NGVM portal, Grafana (development)",
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": False,
        "clientAuthenticatorType": "client-secret",
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": [f"https://{host}/login/generic_oauth"],
        "webOrigins": [f"https://{host}"],
        "attributes": {"pkce.code.challenge.method": "S256"},
        "protocolMappers": [GROUPS_MAPPER],
    }
    uris = json.dumps(client["redirectUris"])
    origins = json.dumps(client["webOrigins"])
    return [
        f'cid="$($KC get clients -r $R -q clientId={PORTAL_CLIENT} --fields id --format csv --noquotes '
        '--config $CFG)" || exit 1',
        'if [ -z "$cid" ]; then',
        '  $KC create clients -r $R -f - -s secret="$NGVM_DEV_IDP_PORTAL_SECRET" --config $CFG '
        "> /dev/null <<'JSON' || exit 1",
        json.dumps(client),
        "JSON",
        f'  echo "dev identity provider: client {PORTAL_CLIENT} created for https://{host}"',
        "else",
        f"  $KC update \"clients/$cid\" -r $R -s 'redirectUris={uris}' -s 'webOrigins={origins}' "
        '-s secret="$NGVM_DEV_IDP_PORTAL_SECRET" --config $CFG > /dev/null || exit 1',
        f'  echo "dev identity provider: client {PORTAL_CLIENT} up to date for https://{host}"',
        "fi",
    ]


def tenant_lines(tenant: str, hosts: dict[str, str]) -> list[str]:
    """The addresses of the tenant's own client set again at each deployment (v0.37.2). The realm is
    imported once: a host changed later (a new domain) kept the old redirect URIs, and the sign-in
    failed with "Invalid parameter: redirect_uri" until they were set by hand with kcadm."""
    redirects, origins, logout = addresses(hosts)
    client = f"ngvm-{tenant}"
    attrs = json.dumps({"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": logout})
    return [
        f'cid="$($KC get clients -r $R -q clientId={client} --fields id --format csv --noquotes '
        '--config $CFG)" || exit 1',
        'if [ -n "$cid" ]; then',
        f"  $KC update \"clients/$cid\" -r $R -s 'redirectUris={json.dumps(redirects)}' "
        f"-s 'webOrigins={json.dumps(origins)}' -s 'attributes={attrs}' --config $CFG > /dev/null || exit 1",
        f'  echo "dev identity provider: client {client} up to date ({len(redirects)} redirect URIs)"',
        "else",
        f'  echo "WARN dev identity provider: no client {client} in the realm (deleted in the console?)"',
        "fi",
    ]


def sync_script(users: list[dict], portal: str = "", tenant: str = "", hosts: dict[str, str] | None = None) -> str:
    """The accounts of NGVM_DEV_IDP_USERS the realm lacks, created; the others listed (v0.29.5)."""
    import shlex

    lines = [
        "set -u",
        "KC=/opt/keycloak/bin/kcadm.sh",
        "CFG=/tmp/kcadm-ngvm-sync.config",
        f"R={REALM}",
        'if ! $KC config credentials --server "${KC_SERVER:-http://localhost:8080}" --realm master --user admin '
        '--password "$KC_BOOTSTRAP_ADMIN_PASSWORD" --config $CFG > /dev/null 2>&1; then',
        '  echo "WARN dev identity provider: accounts not checked (the admin\'s password was changed in the console?)"',
        "  exit 0",
        "fi",
        'existing="$($KC get users -r $R --fields username --format csv --noquotes -q max=1000 '
        '--config $CFG)" || exit 1',
        # The image of Keycloak is a minimal one: the shell only, no grep nor awk (v0.35.1).
        'has() { while read -r have; do if [ "$have" = "$1" ]; then return 0; fi; done; return 1; }',
        "group_id() { $KC get groups -r $R --fields id,name --format csv --noquotes --config $CFG | "
        'while IFS=, read -r id name; do if [ "$name" = "$1" ]; then echo "$id"; fi; done; }',
        "created=0; failed=0",
    ]
    for i, u in enumerate(users):
        email = shlex.quote(u["email"])
        groups = " ".join(shlex.quote(g) for g in MEMBERSHIP[u["group"]])
        first = shlex.quote(first_name(u["email"]))
        lines += [
            f"if ! printf '%s\\n' \"$existing\" | has {email}; then",
            f"  if $KC create users -r $R -s username={email} -s email={email} -s emailVerified=true -s enabled=true "
            f"-s firstName={first} -s lastName=dev -s 'requiredActions=[\"UPDATE_PASSWORD\"]' "
            "--config $CFG > /dev/null &&",
            f'    $KC set-password -r $R --username {email} --new-password "$NGVM_DEV_IDP_PW_{i}" --temporary '
            "--config $CFG; then",
            f'    uid="$($KC get users -r $R -q username={email} -q exact=true --fields id --format csv --noquotes '
            '--config $CFG)"',
            f'    for g in {groups}; do gid="$(group_id "$g")"; '
            '[ -n "$gid" ] && $KC update "users/$uid/groups/$gid" -r $R -s realm=$R -s userId="$uid" '
            '-s groupId="$gid" -n --config $CFG || failed=1; done',
            f'    echo "dev identity provider: account {u["email"]} ({u["group"]}) created, password '
            f'dev-idp-password-{i}"',
            "    created=$((created + 1))",
            f'  else echo "WARN dev identity provider: account {u["email"]} not created (the reason above)"; '
            "failed=1; fi",
            "fi",
        ]
    named = " ".join(shlex.quote(u["email"]) for u in users)
    lines += [
        f'for a in $(printf \'%s\\n\' "$existing"); do case " {named} " in *" $a "*) ;; *) '
        'echo "dev identity provider: account $a kept (made in the console, not in NGVM_DEV_IDP_USERS)";; esac; done',
        'echo "dev identity provider: $created account(s) created, the others left as they are"',
        *(tenant_lines(tenant, hosts) if tenant and hosts else []),
        *(portal_lines(portal) if portal else []),
        "rm -f $CFG",
        "exit $failed",
    ]
    return "\n".join(lines) + "\n"


def values(tenant: str, env: dict[str, str]) -> tuple[dict, dict[str, str]]:
    host = env.get("NGVM_DEV_IDP_HOST", "").strip().lower()
    if not HOST.match(host):
        raise ValueError("NGVM_DEV_IDP_HOST: a host name, e.g. idp-dev.apps.example.org")
    names = (("chat", "NGVM_CHAT_HOST"), ("alerts", "NGVM_ALERTS_HOST"), ("dispatch", "NGVM_DISPATCH_HOST"))
    hosts = {k: env.get(v, "").strip().lower() for k, v in names}
    if not any(hosts.values()):
        raise ValueError("NGVM_DEV_IDP_HOST: no NGVM_CHAT_HOST, NGVM_ALERTS_HOST nor NGVM_DISPATCH_HOST to sign in to")
    users = users_of(env.get("NGVM_DEV_IDP_USERS", ""))
    ingress = {
        "controller": env.get("NGVM_CHAT_INGRESS_CONTROLLER") or env.get("NGVM_INTAKE_INGRESS_CONTROLLER") or "nginx",
        "className": env.get("NGVM_CHAT_INGRESS_CLASS") or env.get("NGVM_INTAKE_INGRESS_CLASS") or "",
        "clusterIssuer": env.get("NGVM_CHAT_CLUSTER_ISSUER") or env.get("NGVM_INTAKE_CLUSTER_ISSUER") or "",
        "tlsSecret": env.get("NGVM_DEV_IDP_TLS_SECRET", ""),
    }
    dev = {
        "enabled": True,
        "host": host,
        "users": len(users),
        "ingress": ingress,
        "realm": realm(tenant, users, hosts),
        "accounts": sync_script(users, portal_host(env), tenant, hosts),
        "portal": bool(portal_host(env)),
    }
    if env.get("NGVM_DEV_IDP_STORAGE_CLASS", "").strip():
        dev["storage"] = {"storageClass": env["NGVM_DEV_IDP_STORAGE_CLASS"].strip()}
    oidc = {
        "NGVM_OIDC_ISSUER": f"https://{host}/realms/{REALM}",
        "NGVM_OIDC_CLIENT_ID": f"ngvm-{tenant}",
        "NGVM_OIDC_READERS": GROUPS["readers"],
        "NGVM_OIDC_VALIDATORS": GROUPS["validators"],
        "NGVM_OIDC_ADMINS": GROUPS["admins"],
        "NGVM_OIDC_IN_CLUSTER": "true",
        "NGVM_OIDC_PROVIDER_NAME": "NGVM DEV",
    }
    return {"devIdp": dev}, oidc


def main(argv: list[str]) -> int:
    import os

    if len(argv) not in (4, 5):
        print(__doc__, file=sys.stderr)
        return 2
    tenant = argv[1]
    try:
        out, oidc = values(tenant, dict(os.environ))
    except ValueError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    with open(argv[2], "w", encoding="utf-8") as f:
        json.dump(out, f)
    with open(argv[3], "w", encoding="utf-8") as f:
        for k, v in oidc.items():
            f.write(f"export {k}='{v}'\n")
    users = users_of(os.environ.get("NGVM_DEV_IDP_USERS", ""))
    if len(argv) == 5:
        with open(argv[4], "w", encoding="utf-8") as f:
            f.write(out["devIdp"]["accounts"])
    for i, u in enumerate(users):
        print(f"dev identity provider: dev-idp-password-{i} {u['email']} ({u['group']})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
