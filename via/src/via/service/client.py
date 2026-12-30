# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The tenant's jobs talking to the watch service: the daily run (inventory), the watch, the send job."""

from __future__ import annotations

import base64
import datetime as dt
import gzip
import json
import os
import secrets
from pathlib import Path
from typing import Any

import httpx

TIMEOUT = 120.0
# The files of a passage go in batches of this many bytes (v0.27.4, NGVM_WATCH_BATCH_MB): a passage
# that drafted many alerts was refused whole (413) and could never be recorded.
BATCH_BYTES = 8 * 1024 * 1024


class ServiceError(RuntimeError):
    def __init__(self, message: str, retry: bool):
        super().__init__(message)
        self.retry = retry


class WatchClient:
    def __init__(self, base_url: str, tenant: str, token: str, transport: httpx.BaseTransport | None = None):
        self.tenant = tenant
        self._c = httpx.Client(
            base_url=f"{base_url.rstrip('/')}/v1/tenants/{tenant}",
            headers={"Authorization": f"Bearer {token}", "User-Agent": "ngvm-via"},
            timeout=httpx.Timeout(TIMEOUT, connect=10.0),
            transport=transport,
        )

    def close(self) -> None:
        self._c.close()

    def _call(self, method: str, path: str, body: Any = None, missing_ok: bool = False) -> httpx.Response | None:
        try:
            if body is None:
                r = self._c.request(method, path)
            else:
                r = self._c.request(
                    method,
                    path,
                    content=gzip.compress(json.dumps(body).encode(), 6),
                    headers={"Content-Encoding": "gzip", "Content-Type": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise ServiceError(f"watch service unreachable: {exc}", retry=True) from exc
        if r.status_code == 404 and missing_ok:
            return None
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail") or r.text[:200]
            except ValueError:
                detail = r.text[:200]
            raise ServiceError(f"{method} {path} refused ({r.status_code}): {detail}", retry=r.status_code >= 500)
        return r

    # -- the watch -----------------------------------------------------------------------------
    def state(self) -> bytes | None:
        r = self._call("GET", "/watch/state", missing_ok=True)
        return r.content if r is not None else None

    def inventory(self, dest: Path) -> bool:
        """The last daily inventory into dest/<tenant>/: False when the service has none yet. Its
        findings compact (watch-findings.json, v0.23.19), else as before (findings.json)."""
        files = {}
        r = self._call("GET", "/inventory/assets.json", missing_ok=True)
        if r is None:
            return False
        files["assets.json"] = r.content
        for name in ("watch-findings.json", "findings.json"):
            r = self._call("GET", f"/inventory/{name}", missing_ok=True)
            if r is not None:
                files[name] = r.content
                break
        else:
            return False
        base = dest / self.tenant
        base.mkdir(parents=True, exist_ok=True)
        for name in ("watch-findings.json", "findings.json"):
            (base / name).unlink(missing_ok=True)
        for name, data in files.items():
            (base / name).write_bytes(data)
        return True

    def applications(self) -> dict[str, Any]:
        """The tenant's applications table (v0.23.3)."""
        return self._call("GET", "/applications").json()

    def put_proposals(self, proposals: list[dict[str, Any]]) -> dict[str, Any]:
        return self._call("POST", "/applications/proposals", {"proposals": proposals}).json()

    def put_run(
        self, state: dict, events: list[dict], alerts_dir: Path | None, batch_bytes: int | None = None
    ) -> dict[str, Any]:
        """The passage: its state, events and alerts' files. The files go in batches first when they do
        not fit in one body (v0.27.4); the passage is named, so that sending it again records it once."""
        batch = batch_bytes or _batch_bytes()
        names: list[str] = []
        if alerts_dir and (alerts_dir / "index.json").exists():
            index = json.loads((alerts_dir / "index.json").read_text(encoding="utf-8"))
            if index:
                names = sorted({"index.json"} | {n for a in index for n in _files_of(a)})
        passage = f"{dt.datetime.now(dt.UTC).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(6)}"
        sizes = {n: (alerts_dir / n).stat().st_size for n in names} if alerts_dir else {}
        inline = names
        if sum(sizes.values()) > batch:
            batches = _batches(sizes, batch)
            try:
                for group in batches:
                    files = {n: base64.b64encode((alerts_dir / n).read_bytes()).decode() for n in group}
                    self._call("POST", f"/watch/runs/{passage}/files", {"files": files})
                inline = []
            except ServiceError as exc:
                if "(404)" not in str(exc):
                    raise
                inline = names  # a service before v0.27.4: the passage whole, as before
        files = {n: base64.b64encode((alerts_dir / n).read_bytes()).decode() for n in inline} if inline else {}
        body = {"state": state, "events": events, "files": files, "passage": passage}
        return self._call("POST", "/watch/runs", body).json()

    # -- the daily run -------------------------------------------------------------------------
    def put_inventory(self, assets: dict, findings: dict) -> dict[str, Any]:
        """`findings`: ngvm.watch_findings/1 (v0.23.19) or vulnops.findings/2."""
        key = "watch_findings" if findings.get("schema") == "ngvm.watch_findings/1" else "findings"
        return self._call("POST", "/inventory", {"assets": assets, key: findings}).json()

    def status(self) -> dict[str, Any]:
        return self._call("GET", "/status").json()

    # -- the send job --------------------------------------------------------------------------
    def alerts(self, status: str = "all") -> list[dict[str, Any]]:
        out, offset = [], 0
        while True:
            page = self._call("GET", f"/alerts?status={status}&limit=200&offset={offset}").json()
            out += page["items"]
            if "next_offset" not in page:
                return out
            offset = page["next_offset"]

    def alert(self, alert_id: str) -> dict[str, Any] | None:
        r = self._call("GET", f"/alerts/{alert_id}", missing_ok=True)
        return r.json() if r is not None else None

    def fetch(self, alert: dict[str, Any], dest: Path) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        for name in _files_of(alert):
            (dest / name).write_bytes(self._call("GET", f"/alerts/{alert['id']}/files/{name}").content)

    def edit(self, alert_id: str) -> str | None:
        """The sheet a validator corrected on the review page, or None."""
        r = self._call("GET", f"/alerts/{alert_id}/edit", missing_ok=True)
        return r.text if r is not None else None

    def translation(self, alert_id: str, lang: str) -> str | None:
        r = self._call("GET", f"/alerts/{alert_id}/translations/{lang}", missing_ok=True)
        return r.text if r is not None else None

    def put_translation(
        self, alert_id: str, lang: str, source_hash: str, source: str, text: str | None = None, error: str | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"language": lang, "source_hash": source_hash, "source": source}
        body.update({"text": text} if text is not None else {"error": error or "failed"})
        return self._call("POST", f"/alerts/{alert_id}/translations", body).json()

    def poll_run(self, report: dict[str, Any]) -> dict[str, Any]:
        """v0.39.2: the launcher says the run it sees; the run a validator asked for, if any."""
        return self._call("POST", "/run-requests/poll", report).json()

    def add_events(self, events: list[dict]) -> dict[str, Any]:
        return self._call("POST", "/events", {"events": events}).json()


def _files_of(entry: dict[str, Any]) -> list[str]:
    names = [f"{entry['id']}.md", f"{entry['id']}.html"]
    if entry.get("docx"):
        names.append(entry["docx"])
    names += [n for n in (entry.get("ctx") or {}).values() if isinstance(n, str)]
    return names


def _batch_bytes() -> int:
    """NGVM_WATCH_BATCH_MB (1 to 64), else 8 MB of files per batch."""
    raw = os.environ.get("NGVM_WATCH_BATCH_MB", "").strip()
    if raw.isdigit() and 1 <= int(raw) <= 64:
        return int(raw) * 1024 * 1024
    return BATCH_BYTES


def _batches(sizes: dict[str, int], limit: int) -> list[list[str]]:
    """The files in groups of at most `limit` bytes, in name order; a file larger than that alone."""
    out: list[list[str]] = []
    group: list[str] = []
    size = 0
    for name in sorted(sizes):
        if group and size + sizes[name] > limit:
            out.append(group)
            group, size = [], 0
        group.append(name)
        size += sizes[name]
    if group:
        out.append(group)
    return out
