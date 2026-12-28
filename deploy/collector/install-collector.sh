#!/bin/bash
# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
# Install an NGVM collector on a VM near a network (docs/collectors.md §2): configuration, image,
# one systemd service and timer per connector. It can be run again: each step only does what is
# missing. No secret is printed or passed as a command argument.
#
#   sudo bash install-collector.sh --tenant lab --collector lab-lan \
#     --service https://detect-lab.apps.example.org \
#     --image registry.example.org/vulnops/ngvm/detect:v0.18.1 \
#     [--openvas-hosts "192.0.2.0/24, 198.51.100.0/24" --gvm-socket-volume <docker volume of gvmd.sock>] \
#     [--gvm-user ngvm-scan] [--schedule "*-*-* 07:30:00"] \
#     [--instance <tenant>] [--connectors connectors.yaml]
#
# --instance (v0.29.4): one VM serves several tenants, each its own instance: configuration in
# /etc/ngvm/collector-<instance>, data in /var/lib/ngvm-<instance>, units ngvm-collector-<instance>@…
# Without it, the layout of a single tenant (/etc/ngvm/collector, ngvm-collector@…) is kept.
# --connectors (v0.29.4): the connectors besides SSH and OpenVAS (Cyberwatch, SentinelOne, Wazuh, iTop),
# lines `  - {name: …, type: …}` as `ngvm tenant new` writes them; kept in the configuration folder
# and read again at the next run of the script. A connector of collector.yaml found in neither is
# never dropped silently: the script stops and names it.
#
# Files read from the current folder when the step needs them (removed once installed):
#   scan_key               private key of the read-only scan account (SSH targets)
#   targets.yaml           the targets file of the tenant project (client = --tenant)
#   registry-user.txt, registry-password.txt   a deploy token with read_registry, to pull the image
# Already in place (made by hand, docs/collectors.md §2):
#   /etc/ngvm/collector/token    the collector's token, also in NGVM_COLLECTOR_TOKEN_<ID>
#   /etc/ngvm/collector/ca.pem   CA of the push endpoint's certificate
#   /etc/docker/certs.d/<registry>/ca.crt   CA of the registry, when private
#
# With --openvas-hosts, the collector drives gvmd on this host through its socket (Greenbone
# Community Edition with Docker Compose): it makes the GMP account --gvm-user in gvmd when
# /etc/ngvm/collector/gvm.env is missing, and gives the network scan a connector of its own.

set -eu

usage() { sed -n '3,/^set -eu/p' "$0" | grep '^#' | sed 's/^# \{0,1\}//'; }

TENANT="" COLLECTOR="" SERVICE="" IMAGE="" OPENVAS_HOSTS="" SOCKET_VOLUME=""
GVM_USER="ngvm-scan" SCHEDULE="*-*-* 07:30:00" INSTANCE="" EXTRA=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tenant) TENANT=$2; shift 2 ;;
    --collector) COLLECTOR=$2; shift 2 ;;
    --service) SERVICE=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --openvas-hosts) OPENVAS_HOSTS=$2; shift 2 ;;
    --gvm-socket-volume) SOCKET_VOLUME=$2; shift 2 ;;
    --gvm-user) GVM_USER=$2; shift 2 ;;
    --schedule) SCHEDULE=$2; shift 2 ;;
    --instance) INSTANCE=$2; shift 2 ;;
    --connectors) EXTRA=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
ID_RE='^[a-z0-9][a-z0-9-]{0,62}$'
for pair in "tenant:$TENANT" "collector:$COLLECTOR"; do
  if ! printf '%s' "${pair#*:}" | grep -Eq "$ID_RE"; then
    echo "--${pair%%:*} is required: lower-case letters, digits and dashes" >&2; exit 2
  fi
done
case "$SERVICE" in https://*) ;; *) echo "--service is required: the https URL of the push endpoint" >&2; exit 2 ;; esac
if [ -z "$IMAGE" ]; then echo "--image is required: <registry>/<path>/detect:<release tag>" >&2; exit 2; fi
if [ -n "$INSTANCE" ] && ! printf '%s' "$INSTANCE" | grep -Eq "$ID_RE"; then
  echo "--instance: lower-case letters, digits and dashes (the tenant id)" >&2; exit 2
fi
if [ -n "$EXTRA" ] && [ ! -s "$EXTRA" ]; then echo "--connectors $EXTRA: missing or empty" >&2; exit 2; fi
if [ -n "$OPENVAS_HOSTS" ] && [ -z "$SOCKET_VOLUME" ]; then
  echo "--openvas-hosts needs --gvm-socket-volume (docker volume ls | grep gvmd)" >&2; exit 2
fi
if [ "$(id -u)" -ne 0 ]; then echo "run it with sudo" >&2; exit 1; fi

if [ -n "$INSTANCE" ]; then
  C=/etc/ngvm/collector-$INSTANCE DATA=/var/lib/ngvm-$INSTANCE SSHD=/var/lib/ngvm-ssh-$INSTANCE
  UNIT=ngvm-collector-$INSTANCE RUN=/run/ngvm-collector-$INSTANCE
else
  C=/etc/ngvm/collector DATA=/var/lib/ngvm SSHD=/var/lib/ngvm-ssh UNIT=ngvm-collector RUN=/run/ngvm-collector
fi
HERE=$(pwd)
REGISTRY=${IMAGE%%/*}
step() { echo "== $*"; }
fail() { echo "$*" >&2; exit 1; }

# v0.37.2: the container engine, Docker or Podman. A VM with Podman and no `docker` alias stopped the
# script at the pull (docker: command not found). The units call the engine found, by its full path;
# with Podman, --http-proxy=false keeps the host's proxy variables out of the agent (it reaches the
# push endpoint directly, as the units made by hand did) and there is no docker.service to wait for.
ENGINE_BIN="" ENGINE_KIND=""
if command -v docker > /dev/null 2>&1; then
  ENGINE_BIN=$(command -v docker)
  if docker --version 2>/dev/null | grep -qi podman; then ENGINE_KIND=podman; else ENGINE_KIND=docker; fi
elif command -v podman > /dev/null 2>&1; then
  ENGINE_BIN=$(command -v podman) ENGINE_KIND=podman
else
  fail "neither docker nor podman found (sudo dnf install -y podman)"
fi
if [ "$ENGINE_KIND" = podman ] && command -v podman > /dev/null 2>&1; then ENGINE_BIN=$(command -v podman); fi
docker() { "$ENGINE_BIN" "$@"; }
echo "container engine: $ENGINE_KIND ($ENGINE_BIN)"
RUN_FLAGS="" ENGINE_UNIT=""
if [ "$ENGINE_KIND" = podman ]; then RUN_FLAGS="--http-proxy=false "; else ENGINE_UNIT=" docker.service"; fi

step "folders"
install -d -m 0750 -o 10001 -g 10001 "$C" "$C/ssh" "$DATA" "$SSHD"
for f in "$C/token" "$C/ca.pem"; do [ -s "$f" ] || fail "missing $f (docs/collectors.md §2)"; done
grep -q 'BEGIN CERTIFICATE' "$C/ca.pem" || fail "$C/ca.pem is not a certificate"

step "connectors besides SSH and OpenVAS"
if [ -n "$EXTRA" ]; then
  grep -Eq '^  - \{.*"?type"?: *"?[a-z-]+' "$EXTRA" || fail "$EXTRA: lines '  - {name: …, type: …}' expected"
  install -m 0640 -o 10001 -g 10001 "$EXTRA" "$C/connectors.yaml"
fi
[ ! -s "$C/connectors.yaml" ] || grep -c '^  - ' "$C/connectors.yaml" | sed 's/^/connectors.yaml: /'

step "targets.yaml"
TARGETS=1
if [ ! -s "$C/targets.yaml" ]; then
  if [ -s "$HERE/targets.yaml" ]; then
    install -m 0640 -o 10001 -g 10001 "$HERE/targets.yaml" "$C/targets.yaml"
  elif [ -s "$C/connectors.yaml" ] && [ -z "$OPENVAS_HOSTS" ]; then
    TARGETS=0; echo "no targets file: no SSH nor OpenVAS on this collector"
  else
    fail "missing $HERE/targets.yaml (the targets file of the tenant project)"
  fi
fi
SSH_TARGETS=0
if [ "$TARGETS" -eq 1 ]; then
  grep -Eq "^client: *['\"]?$TENANT['\"]? *$" "$C/targets.yaml" || fail "$C/targets.yaml: 'client: $TENANT' expected"
  if grep -q '^targets:' "$C/targets.yaml"; then SSH_TARGETS=1; fi
fi

if [ "$SSH_TARGETS" -eq 1 ]; then
  step "scan key"
  if [ ! -s "$C/ssh/scan_key" ]; then
    [ -s "$HERE/scan_key" ] || fail "missing $HERE/scan_key (private key of the scan account)"
    tr -d '\r' < "$HERE/scan_key" | sed -e '$a\' > "$C/ssh/scan_key"
    chown 10001:10001 "$C/ssh/scan_key"; chmod 0600 "$C/ssh/scan_key"
    rm -f "$HERE/scan_key"
  fi
  ssh-keygen -y -f "$C/ssh/scan_key" > /dev/null || fail "$C/ssh/scan_key is not a usable private key"
  echo "key: $(ssh-keygen -l -f "$C/ssh/scan_key")"
  grep -q 'identity_file:' "$C/targets.yaml" || fail "$C/targets.yaml: add 'identity_file:' under ssh:"
  sed -i "s#identity_file: .*#identity_file: $C/ssh/scan_key#" "$C/targets.yaml"
fi

if [ -n "$OPENVAS_HOSTS" ]; then
  step "openvas section"
  if grep -q '^openvas:' "$C/targets.yaml"; then
    sed -i "/^openvas:/,/^[^ #]/ s#^\(  gmp:\).*#\1 unix:///run/gvmd/gvmd.sock#" "$C/targets.yaml"
  else
    printf '\nopenvas:\n  gmp: unix:///run/gvmd/gvmd.sock\n  hosts: [%s]\n  min_qod: 70\n  timeout_minutes: 240\n  reuse_hours: 6\n' \
      "$OPENVAS_HOSTS" >> "$C/targets.yaml"
  fi
  [ "$(grep -c '^openvas:' "$C/targets.yaml")" -eq 1 ] || fail "$C/targets.yaml: one openvas section expected"
  grep -A6 '^openvas:' "$C/targets.yaml"

  step "GMP account and gvm.env"
  if [ ! -s "$C/gvm.env" ]; then
    GVMD=$(docker ps --format '{{.Names}}' | grep -E '(^|[-_])gvmd([-_][0-9]+)?$' | head -1 || true)
    [ -n "$GVMD" ] || fail "no gvmd container (docker ps)"
    if docker exec -u gvmd "$GVMD" gvmd --get-users 2>/dev/null | grep -qx "$GVM_USER"; then
      fail "the account $GVM_USER exists but $C/gvm.env is missing: write it by hand (root, 0600), or set a new password with docker exec -u gvmd $GVMD gvmd --user=$GVM_USER --new-password=…"
    fi
    out=$(docker exec -u gvmd "$GVMD" gvmd --create-user="$GVM_USER" 2>&1)
    pw=$(printf '%s\n' "$out" | sed -n "s/.*password '\(.*\)'.*/\1/p")
    [ -n "$pw" ] || fail "creation of $GVM_USER: unexpected answer of gvmd"
    ( umask 077; printf 'NGVM_GVM_USER=%s\nNGVM_GVM_PASSWORD=%s\n' "$GVM_USER" "$pw" > "$C/gvm.env" )
    chown root:root "$C/gvm.env"; chmod 0600 "$C/gvm.env"
    unset pw out
    echo "account $GVM_USER made, its password in $C/gvm.env (root only)"
  else
    echo "$C/gvm.env present"
  fi
fi

step "collector.yaml"
names() { sed -n 's/^  - {"\{0,1\}name"\{0,1\}: *"\{0,1\}\([a-z0-9-]*\)"\{0,1\},.*/\1/p' "$1"; }
NEW=$(mktemp)
{
  printf 'collector: %s\ntenant: %s\nservice: %s\ntoken_file: %s/token\nca_file: %s/ca.pem\n' \
    "$COLLECTOR" "$TENANT" "$SERVICE" "$C" "$C"
  printf 'work: %s/work\nspool: %s/spool\nconnectors:\n' "$DATA" "$DATA"
  if [ "$SSH_TARGETS" -eq 1 ]; then
    printf '  - {name: lan-ssh, type: targets, targets: %s/targets.yaml, ssh: true, openvas: false}\n' "$C"
  fi
  if [ -n "$OPENVAS_HOSTS" ] || { [ "$TARGETS" -eq 1 ] && grep -q '^openvas:' "$C/targets.yaml"; }; then
    printf '  - {name: lan-openvas, type: targets, targets: %s/targets.yaml, ssh: false, openvas: true}\n' "$C"
  fi
  [ ! -s "$C/connectors.yaml" ] || grep '^  - ' "$C/connectors.yaml"
} > "$NEW"
if [ -s "$C/collector.yaml" ]; then
  for old in $(names "$C/collector.yaml"); do
    names "$NEW" | grep -qx "$old" || { rm -f "$NEW"; fail "the connector $old of $C/collector.yaml would be lost: put its line in a file given with --connectors"; }
  done
  cp -p "$C/collector.yaml" "$C/collector.yaml.bak-$(date +%Y%m%d%H%M%S)"
fi
mv "$NEW" "$C/collector.yaml"
chown 10001:10001 "$C/collector.yaml"; chmod 0640 "$C/collector.yaml"
CONNECTORS=$(names "$C/collector.yaml")
[ -n "$CONNECTORS" ] || fail "no connector: neither targets, --openvas-hosts nor --connectors"

step "image $IMAGE"
# v0.29.0: with Podman (docker may be its alias), a login goes to $XDG_RUNTIME_DIR/containers/auth.json
# (/run/containers/0, lost at reboot) and that file wins over the persistent one: a stale login there
# (an old robot account) made the pull of a new image fail. The login goes to the persistent file, the
# registry's entry of the runtime file is removed, and the pull reads the persistent file.
AUTH=()
if [ "$ENGINE_KIND" = podman ]; then
  AUTHFILE=/root/.config/containers/auth.json
  install -d -m 0700 /root/.config/containers
  for stale in "${XDG_RUNTIME_DIR:-/run/containers/0}/containers/auth.json" /run/containers/0/auth.json; do
    if [ -s "$stale" ] && grep -q "\"$REGISTRY\"" "$stale"; then
      docker logout --authfile "$stale" "$REGISTRY" > /dev/null 2>&1 || true
      echo "stale login to $REGISTRY removed from $stale"
    fi
  done
  AUTH=(--authfile "$AUTHFILE")
fi
if ! docker image inspect "$IMAGE" > /dev/null 2>&1; then
  if [ -s "$HERE/registry-user.txt" ] && [ -s "$HERE/registry-password.txt" ]; then
    docker login "${AUTH[@]}" "$REGISTRY" -u "$(cat "$HERE/registry-user.txt")" --password-stdin < "$HERE/registry-password.txt"
  fi
  docker pull "${AUTH[@]}" -q "$IMAGE"
fi
rm -f "$HERE/registry-password.txt"

GROUP_ADD="" ENV_FILE="" SOCKET_MOUNT=""
if [ -n "$OPENVAS_HOSTS" ]; then
  step "gvmd socket"
  perm=$(docker run --rm -v "$SOCKET_VOLUME:/run/gvmd" --entrypoint stat "$IMAGE" -c '%a %g' /run/gvmd/gvmd.sock)
  echo "gvmd.sock: mode ${perm% *}, group ${perm#* }"
  case "${perm% *}" in *6|*7) ;; *) GROUP_ADD="--group-add ${perm#* } " ;; esac
  ENV_FILE="  --env-file $C/gvm.env \\"
  SOCKET_MOUNT="  -v $SOCKET_VOLUME:/run/gvmd \\"
fi

step "configuration read by the agent"
docker run --rm --user 10001:10001 -v "$C:$C:ro" --entrypoint python3 "$IMAGE" -c "
from pathlib import Path
from detect.agent import load_config
from detect.collect import load_targets
cfg = load_config('$C/collector.yaml')
cfg.token()
print('agent:', cfg.collector, cfg.tenant, [c.name for c in cfg.connectors])
if Path('$C/targets.yaml').is_file():
    tf = load_targets('$C/targets.yaml')
    print('SSH targets:', len(tf.targets), '; openvas:', tf.openvas.gmp if tf.openvas else 'none')
"

step "systemd units"
# unit DESCRIPTION NAME COMMAND [PRE]: a oneshot service that runs the agent in the image.
unit() {
  cat <<EOF
[Unit]
Description=$1
Wants=network-online.target$ENGINE_UNIT
After=network-online.target$ENGINE_UNIT

[Service]
Type=oneshot
SuccessExitStatus=3
TimeoutStartSec=6h
EOF
  [ -z "${4:-}" ] || printf 'ExecStartPre=%s\n' "$4"
  printf 'ExecStart=%s run --rm %s--name %s --user 10001:10001 %s\\\n' "$ENGINE_BIN" "$RUN_FLAGS" "$2" "$GROUP_ADD"
  [ -z "$ENV_FILE" ] || printf '%s\n' "$ENV_FILE"
  printf '  -v %s:%s:ro \\\n  -v %s:%s \\\n  -v %s:/home/ngvm/.ssh \\\n' "$C" "$C" "$DATA" "$DATA" "$SSHD"
  [ -z "$SOCKET_MOUNT" ] || printf '%s\n' "$SOCKET_MOUNT"
  [ -z "${4:-}" ] || printf '  -v %s:/run/ngvm-collector:ro \\\n' "$RUN"
  printf '  %s \\\n  %s\n' "$IMAGE" "$3"
}
unit "NGVM collector${INSTANCE:+ $INSTANCE}, connector %i" "$UNIT-%i" \
  "detect agent run --config $C/collector.yaml --connector %i" > "/etc/systemd/system/$UNIT@.service"
# The poll (v0.23.10): every 5 minutes, the timers of the connectors reported (the next scans) and
# the actions a validator confirmed carried out. It only connects out, like the push.
unit "NGVM collector${INSTANCE:+ $INSTANCE}, poll" "$UNIT-poll" \
  "detect agent poll --config $C/collector.yaml --timers /run/ngvm-collector/timers.json" \
  "/bin/sh -c 'mkdir -p $RUN && systemctl list-timers \"$UNIT@*\" --all -o json > $RUN/timers.json'" \
  > "/etc/systemd/system/$UNIT-poll.service"
cat > "/etc/systemd/system/$UNIT-poll.timer" <<EOF
[Unit]
Description=NGVM collector${INSTANCE:+ $INSTANCE}, poll every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
EOF
cat > "/etc/systemd/system/$UNIT@.timer" <<EOF
[Unit]
Description=NGVM collector${INSTANCE:+ $INSTANCE}, connector %i, daily

[Timer]
OnCalendar=$SCHEDULE
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
for c in $CONNECTORS; do systemctl enable --now "$UNIT@$c.timer"; done
systemctl enable --now "$UNIT-poll.timer"
systemctl list-timers "$UNIT@*" --no-pager

echo
echo "installed. First runs:"
for c in $CONNECTORS; do
  echo "  sudo systemctl start --no-block $UNIT@$c.service; journalctl -u $UNIT@$c.service -f"
done
