# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The dependencies' CVEs (pip-audit's JSON) through the policy of v0.38.2.

Fails (exit 1) on a vulnerability that has a fixed version and is not accepted in
security/accepted.yaml; a vulnerability without a fix is reported, not blocking: there is nothing
to upgrade to. Usage: python scripts/security/pip_audit_gate.py audit.json
"""

from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

import yaml

ACCEPTED = Path(__file__).resolve().parents[2] / "security" / "accepted.yaml"


def accepted(today: date) -> dict[str, str]:
    """The accepted ids of the `deps` section, those whose `until` has not passed."""
    data = yaml.safe_load(ACCEPTED.read_text(encoding="utf-8")) if ACCEPTED.exists() else {}
    out = {}
    for e in (data or {}).get("deps") or []:
        until = e.get("until")
        if until and date.fromisoformat(str(until)) < today:
            continue
        out[str(e["id"])] = str(e.get("why") or "")
    return out


def main(argv: list[str]) -> int:
    report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    ok = accepted(date.today())
    blocking, reported = [], []
    seen: set[tuple[str, str, str]] = set()
    for dep in report.get("dependencies") or []:
        for v in dep.get("vulns") or []:
            key = (str(dep.get("name")), str(dep.get("version")), str(v.get("id")))
            if key in seen:  # pip-audit lists a vulnerability once per source (PyPI, OSV): said once
                continue
            seen.add(key)
            ids = {v.get("id"), *(v.get("aliases") or [])}
            fixes = ", ".join(v.get("fix_versions") or []) or "none"
            line = f"{dep.get('name')} {dep.get('version')}: {v.get('id')} fix {fixes}"
            if ids & set(ok):
                print(f"accepted  {line} ({ok[next(iter(ids & set(ok)))]})")
            elif v.get("fix_versions"):
                blocking.append(line)
            else:
                reported.append(line)
    for line in reported:
        print(f"no fix    {line}")
    for line in blocking:
        print(f"BLOCKING  {line}")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
