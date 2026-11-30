# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Exports of other tools, read as rows (v0.32.0): CSV (any delimiter Excel writes: comma, semicolon,
tab), JSON (a list of objects, or an object holding one under `data`, `items`, `results`, `assets`,
`findings`), JSON lines. Used by the EASM, CSPM and attack-path imports.

A column is found by the first of its candidate names present in the row (case, spaces, dashes and
underscores ignored), or by the name the settings give (`columns`): exports of the same tool differ
between versions and languages, and the operator is the one who sees the file.
"""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any

SUFFIXES = (".csv", ".json", ".jsonl", ".ndjson")
LIST_KEYS = ("data", "items", "results", "assets", "findings", "paths", "records")
MAX_BYTES = 200 * 1024 * 1024


class TabularError(ValueError):
    pass


def _norm(name: str) -> str:
    return re.sub(r"[\s_\-.]+", "", str(name)).lower()


def read_rows(path: Path) -> list[dict[str, Any]]:
    """The rows of an export file."""
    if path.stat().st_size > MAX_BYTES:
        raise TabularError(f"{path.name}: larger than {MAX_BYTES // 1024 // 1024} MB")
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig", errors="replace")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        sample = text[:4096]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        return [dict(r) for r in csv.DictReader(io.StringIO(text), dialect=dialect)]
    if suffix in (".jsonl", ".ndjson"):
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise TabularError(f"{path.name}: not JSON ({exc})") from exc
    if isinstance(data, dict):
        data = next((data[k] for k in LIST_KEYS if isinstance(data.get(k), list)), [data])
    if not isinstance(data, list):
        raise TabularError(f"{path.name}: no list of objects")
    return [r for r in data if isinstance(r, dict)]


def latest(folder: Path) -> Path | None:
    """The newest export of a folder (an EASM or CSPM export is a whole snapshot: the last one is it)."""
    files = [p for p in folder.iterdir() if p.is_file() and p.suffix.lower() in SUFFIXES] if folder.is_dir() else []
    return max(files, key=lambda p: (p.stat().st_mtime, p.name)) if files else None


class Columns:
    """Where each field is in the rows: the name given, else the first candidate present."""

    def __init__(self, candidates: dict[str, tuple[str, ...]], given: dict[str, str] | None = None):
        unknown = set(given or {}) - set(candidates)
        if unknown:
            raise TabularError(f"columns: unknown fields {sorted(unknown)} (among {', '.join(sorted(candidates))})")
        self.candidates, self.given = candidates, dict(given or {})
        self._found: dict[str, str | None] = {}

    def locate(self, row: dict[str, Any]) -> None:
        keys = {_norm(k): k for k in row}
        for field, names in self.candidates.items():
            if field in self.given:
                name = self.given[field]
                self._found[field] = name if name in row else keys.get(_norm(name))
            else:
                self._found[field] = next((keys[_norm(n)] for n in names if _norm(n) in keys), None)

    def get(self, row: dict[str, Any], field: str) -> Any:
        if not self._found:
            self.locate(row)
        key = self._found.get(field)
        if key is None:
            return None
        value: Any = row
        for part in key.split(".") if key not in row else [key]:
            value = value.get(part) if isinstance(value, dict) else None
        return value

    def text(self, row: dict[str, Any], field: str) -> str:
        value = self.get(row, field)
        if isinstance(value, list):
            return ", ".join(str(v) for v in value if v not in (None, ""))
        return str(value).strip() if value not in (None, "") else ""

    def missing(self, *fields: str) -> list[str]:
        return [f for f in fields if self._found.get(f) is None]


def split(value: Any) -> list[str]:
    """A cell holding several values: a list, or a string split on commas, semicolons, spaces."""
    if isinstance(value, list):
        out: list[str] = []
        for v in value:
            out += split(v) if not isinstance(v, dict) else [str(v.get("port") or v.get("value") or "")]
        return [v for v in out if v]
    return [v for v in re.split(r"[,;\s|]+", str(value or "")) if v]
