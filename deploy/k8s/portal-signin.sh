#!/bin/sh
# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
# The sign-in to the portal's Grafana with the tenant's development Keycloak (v0.39.1, docs/dev-idp.md §5),
# run by the job deploy-k8s of the one tenant that has NGVM_DEV_IDP_PORTAL=true, once its own release is
# deployed. Two steps an operator did by hand: the client's secret and the CA into the portal's namespace,
# then grafana.oidc.* in the portal's release. Nothing secret is printed nor passed as an argument.
#
# A portal that cannot be set up is a WARN: the tenant's deployment is done, and Grafana keeps its
# administrator's password. Run again, it changes nothing when nothing has changed.
#
#   ISSUER, SECRET_FILE   the Keycloak's realm, the file of the client's secret; CA_FILE: optional
#   READERS, VALIDATORS, ADMINS   the groups; CHART: the chart ngvm-portal of this version
#   NGVM_PORTAL_NAMESPACE, NGVM_PORTAL_RELEASE   where the portal is (ngvm-portal, portal)

set -u
NS="${NGVM_PORTAL_NAMESPACE:-ngvm-portal}" RELEASE="${NGVM_PORTAL_RELEASE:-portal}"
NAME="$RELEASE-portal"
warn() { echo "WARN portal's sign-in: $*"; exit 0; }

FOUND="$(helm -n "$NS" list --filter "^$RELEASE\$" -o json 2>/dev/null)" || FOUND="[]"
HAS="$(printf '%s' "$FOUND" | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r[0]["chart"].rsplit("-",1)[1] if r else "")' 2>/dev/null)"
[ -n "$HAS" ] || warn "no release $RELEASE in $NS (NGVM_PORTAL_NAMESPACE, NGVM_PORTAL_RELEASE)"
WANT="$(sed -n 's/^version: *//p' "$CHART/Chart.yaml" | tr -d '"')"
OLDER="$(python3 -c 'import sys; v=lambda x: [int(n) for n in x.split(".")]; print(int(v(sys.argv[1]) < v(sys.argv[2])))' "$WANT" "$HAS" 2>/dev/null)"
[ "$OLDER" = 0 ] || warn "the portal is in $HAS, newer than this deployment ($WANT): not taken back"

T="$(mktemp -d)"; chmod 700 "$T"; trap 'rm -rf "$T"' EXIT
set -- --from-file=oidc-client-secret="$SECRET_FILE"
if [ -n "${CA_FILE:-}" ]; then set -- "$@" --from-file=ca.crt="$CA_FILE"; fi
kubectl -n "$NS" create secret generic "$NAME-oidc" "$@" --dry-run=client -o json > "$T/secret.json" || warn "Secret not made"
kubectl -n "$NS" get secret "$NAME-oidc" -o json > "$T/had.json" 2>/dev/null || echo '{}' > "$T/had.json"
SAME="$(python3 -c 'import json,sys; a,b=(json.load(open(p)).get("data") for p in sys.argv[1:]); print(int(a == b))' "$T/secret.json" "$T/had.json")"
if [ "$SAME" != 1 ]; then
  VERB=create; [ "$(cat "$T/had.json")" = '{}' ] || VERB=replace
  kubectl -n "$NS" "$VERB" -f "$T/secret.json" || warn "Secret $NAME-oidc not written in $NS (the agent's rights?)"
fi

python3 - "$T/values.json" "$NAME-oidc" <<'PY' || warn "values not made"
import json, os, sys
groups = lambda *names: list(dict.fromkeys(g.strip() for n in names for g in os.environ.get(n, "").split(",") if g.strip()))
oidc = {"enabled": True, "issuerUrl": os.environ["ISSUER"], "clientId": "ngvm-portal", "inCluster": True,
        "caSecret": sys.argv[2] if os.environ.get("CA_FILE") else "",
        "viewers": groups("READERS", "VALIDATORS"), "admins": groups("ADMINS")}
json.dump({"grafana": {"oidc": oidc}}, open(sys.argv[1], "w"))
PY
helm -n "$NS" get values "$RELEASE" -o json > "$T/now.json" 2>/dev/null || echo '{}' > "$T/now.json"
SET="$(python3 - "$T/values.json" "$T/now.json" <<'PY'
import json, sys
want, now = (((json.load(open(p)) or {}).get("grafana") or {}).get("oidc") or {} for p in sys.argv[1:])
print(int(all(now.get(k) == v for k, v in want.items())))
PY
)"
if [ "$SET" = 1 ]; then
  if [ "$SAME" != 1 ]; then kubectl -n "$NS" rollout restart "deployment/$NAME-grafana" || true; fi
  echo "portal's sign-in: Grafana of $NS signs in with $ISSUER (already set)"
  exit 0
fi
helm upgrade "$RELEASE" "$CHART" -n "$NS" --reset-then-reuse-values -f "$T/values.json" --wait --timeout 5m > /dev/null \
  || warn "the release $RELEASE of $NS was not upgraded: helm -n $NS status $RELEASE"
echo "portal's sign-in: Grafana of $NS signs in with $ISSUER ($HAS -> $WANT)"
