# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""A run started from the pages (v0.39.2): what a validator asked, and what the launcher says of it.

Three parts, so that no page holds a right on the cluster:

  the review page   a validator asks: `full` (every step) or `recompute` (from the step detect, on the last
                    collection). The request is kept with who and when, nothing else is taken
  the watch service gives the request to the launcher and keeps what it answered (one document per tenant)
  the launcher      (`launcher.py`) the only one that may create a job, and only the daily run as deployed;
                    it is reached by nobody: it asks, every few seconds

This module is the middle: a document changed under the store's lock, free of HTTP and of the cluster.
"""

from __future__ import annotations

import datetime as dt
import secrets
from typing import Any

FULL, RECOMPUTE = "full", "recompute"
KINDS = {
    FULL: "every step, the collection included",
    RECOMPUTE: "from the step detect, on the last collection",
}
SILENT = 90  # seconds without a word from the launcher: it is not there
EXPIRES = 600  # seconds a request waits for the launcher, then is dropped: nobody expects it any more
HISTORY = 20


class Refused(ValueError):
    """The request cannot be taken now; the message is for the analyst."""


def _now(now: dt.datetime | None) -> dt.datetime:
    return (now or dt.datetime.now(dt.UTC)).replace(microsecond=0)


def _age(at: Any, now: dt.datetime) -> float:
    try:
        return (now - dt.datetime.fromisoformat(str(at))).total_seconds()
    except (TypeError, ValueError):
        return float("inf")


def _expire(doc: dict[str, Any], now: dt.datetime) -> None:
    pending = doc.get("pending")
    if pending and _age(pending.get("at"), now) > EXPIRES:
        _close(doc, {"error": "the launcher did not take it in time"}, now)


def _close(doc: dict[str, Any], result: dict[str, Any], now: dt.datetime) -> None:
    done = {**doc["pending"], **result, "done_at": now.isoformat()}
    doc["pending"] = None
    doc["history"] = [done, *(doc.get("history") or [])][:HISTORY]


def view(doc: dict[str, Any], now: dt.datetime | None = None) -> dict[str, Any]:
    """What the page shows: whether a run can be asked, and why not."""
    now = _now(now)
    doc = dict(doc)
    _expire(doc, now)
    runner = doc.get("runner") or {}
    why = ""
    if _age(runner.get("at"), now) > SILENT:
        why = "The launcher of the runs does not answer: a run is started with kubectl (docs/operations.md)."
    elif runner.get("running"):
        why = f"A run is going on ({runner['running']})."
    elif doc.get("pending"):
        why = "A run was just asked: it starts within a few seconds."
    return {"why_not": why, "pending": doc.get("pending"), "running": runner.get("running") or "",
            "history": doc.get("history") or []}  # fmt: skip


def ask(doc: dict[str, Any], kind: str, by: str, now: dt.datetime | None = None) -> dict[str, Any]:
    """The request of a validator, kept in `doc`; Refused when a run is going on, or was just asked."""
    now = _now(now)
    if kind not in KINDS:
        raise Refused("Unknown run.")
    _expire(doc, now)
    why = view(doc, now)["why_not"]
    if why:
        raise Refused(why)
    doc["pending"] = {"id": secrets.token_hex(4), "kind": kind, "by": by[:120], "at": now.isoformat()}
    return doc["pending"]


def poll(doc: dict[str, Any], report: dict[str, Any], now: dt.datetime | None = None) -> dict[str, Any] | None:
    """The launcher says the run it sees and how the last request went; the request to carry out, or None.
    A request is given until the launcher answers it: the job's name comes from its id, so it exists once."""
    now = _now(now)
    result = report.get("result")
    pending = doc.get("pending")
    if isinstance(result, dict) and pending and result.get("id") == pending["id"]:
        said = {k: str(result[k])[:200] for k in ("job", "error") if result.get(k)}
        _close(doc, said or {"error": "no answer"}, now)
    _expire(doc, now)
    doc["runner"] = {"at": now.isoformat(), "running": str(report.get("running") or "")[:120]}
    if doc["runner"]["running"]:
        return None
    return doc.get("pending")
