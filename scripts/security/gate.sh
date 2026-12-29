#!/bin/sh
# NGVM security gate (v0.38.2): runs one check and turns its result into the job's colour.
#   gate.sh <mode> <command...>
# mode block:  the check's failure fails the job (red, the merge is stopped)
# mode report: the check's failure exits 3, which the job allows (orange, a warning)
set -u
mode="${1:?mode: block or report}"; shift
"$@"
rc=$?
[ "$rc" -eq 0 ] && exit 0
if [ "$mode" = "report" ]; then
  echo "security: findings reported (mode report, exit $rc): the job is allowed to fail" >&2
  exit 3
fi
exit "$rc"
