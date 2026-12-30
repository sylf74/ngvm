# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Exposure gaps of a client (`exposure_gaps.json` next to assets.json) and the passages between its zones
(`network.json`, v0.39.1), read back by verdict run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ngvm.io import legacy_schema

SCHEMA = "ngvm.exposure_gaps/1"
NETWORK = "ngvm.network/1"


def write_gaps(path: str | Path, client_id: str, gaps: list[dict[str, str]]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"schema": SCHEMA, "client_id": client_id, "gaps": gaps}
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def read_gaps(path: str | Path, client_id: str) -> list[dict[str, str]]:
    """The gaps of `client_id`; none when the file is absent (assets built before v0.11.4)."""
    path = Path(path)
    if not path.exists():
        return []
    data = legacy_schema(json.loads(path.read_text(encoding="utf-8")))
    if data.get("schema") != SCHEMA or data.get("client_id") != client_id:
        raise ValueError(f"{path}: not the exposure gaps of {client_id!r}")
    return list(data.get("gaps", []))


def write_network(path: str | Path, client_id: str, passages: list[dict[str, Any]]) -> Path:
    """Apart from asset_graph.json, which grows with the assets: the triage only needs these few lines."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"schema": NETWORK, "client_id": client_id, "passages": passages}
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def read_network(path: str | Path, client_id: str) -> list[dict[str, Any]]:
    """The passages between the zones of `client_id`; none when the file is absent (before v0.39.1)."""
    path = Path(path)
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != NETWORK or data.get("client_id") != client_id:
        raise ValueError(f"{path}: not the network of {client_id!r}")
    return list(data.get("passages", []))
