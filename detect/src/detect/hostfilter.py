# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Only some hosts of a source (v0.38.1): `hosts` in a connector, names with `*` and `?` as wildcards.

A console (SentinelOne, Orca) often covers more machines than a tenant's perimeter: the hosts of a lab
among those of a whole group. `hosts: ["slvcfngvm0*", "slaz*"]` keeps the machines whose host name or
full name matches one of the patterns, case ignored. A list that matches none of the machines the
source sees fails the connector, naming a few of the names seen, rather than pushing an empty
detection that the run would read as every finding gone (a lesson of v0.37.2).
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable
from typing import Any

PATTERN = re.compile(r"^[A-Za-z0-9*?][A-Za-z0-9.*?_-]{0,252}$")


def parse(data: dict[str, Any], where: str) -> list[str]:
    """The `hosts` of a connector's settings: a list of names or patterns, lower case."""
    raw = data.get("hosts")
    if raw in (None, []):
        return []
    if not isinstance(raw, list) or not all(isinstance(v, str) for v in raw):
        raise ValueError(f"{where}: `hosts` is a list of host names, `*` and `?` as wildcards")
    bad = [v for v in raw if not PATTERN.match(v.strip())]
    if bad:
        raise ValueError(f"{where}: `hosts`: not a host name or pattern: {bad[0]!r}")
    return [v.strip().lower() for v in raw]


def matches(names: Iterable[str], patterns: list[str]) -> bool:
    """Whether one of the names of a host (short, full) matches one of the patterns; True without any."""
    if not patterns:
        return True
    names = [n.strip().lower() for n in names if n and n.strip()]
    return any(fnmatch.fnmatchcase(n, p) for n in names for p in patterns)


def nothing_matched(patterns: list[str], seen: list[str], what: str = "machines") -> str:
    """The message of a list that matched none of the machines the source sees."""
    shown = ", ".join(sorted(seen)[:8]) + (", ..." if len(seen) > 8 else "")
    return f"`hosts` {patterns} matched none of the {len(seen)} {what} seen ({shown})"
