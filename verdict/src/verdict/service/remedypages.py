# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The first block of a decision (v0.41.0): what the vulnerability is, in a few lines, and what to do."""

from __future__ import annotations

import re
from typing import Any

from .pages import card, esc

LINUX = re.compile(r"^In the Linux kernel, the following vulnerability has been resolved:\s*", re.I)
SAFE_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]{0,80}")
RPM = re.compile(r"\.(el|fc|amzn)\d+")
DEB = re.compile(r"ubuntu|deb\d+")
KERNEL = re.compile(r"^(kernel|linux-(image|modules|headers|generic|virtual))")
GIST = 420


def gist(text: str, limit: int = GIST) -> str:
    """The first sentences of a CVE's description, without a kernel's oops report."""
    text = LINUX.sub("", str(text or "").strip())
    text = re.split(r"\n\s*(?:\[\d+\]:?\s*$|BUG:|Call Trace)", text, maxsplit=1, flags=re.M)[0]
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    cut = max(text.rfind(end, 0, limit) for end in (". ", "; "))
    return text[: cut + 1] if cut > limit // 3 else text[:limit].rsplit(" ", 1)[0] + "…"


def command(fixes: list[str]) -> str:
    """The update of the packages the scanners named, by the form of their versions; "" when unsure."""
    pairs = [f.rsplit(" ", 1) for f in fixes if " " in f]
    names = sorted({"'kernel*'" if n.startswith("kernel") else n for n, _ in pairs if SAFE_PACKAGE.fullmatch(n)})
    if not names or len(pairs) != len(fixes) or len(names) > 8:
        return ""
    if all(RPM.search(v) for _, v in pairs):
        return "sudo dnf upgrade " + " ".join(names)
    names = [n.strip("'").rstrip("*") for n in names]
    if all(DEB.search(v) for _, v in pairs):
        return "sudo apt update && sudo apt install --only-upgrade " + " ".join(names)
    return ""


def _link(url: str, label: str) -> str:
    if not url.startswith("https://"):
        return ""
    host = url.split("/", 3)[2]
    return f"<a href='{esc(url)}' rel='noopener noreferrer' target='_blank'>{esc(label)}</a> <small>{esc(host)}</small>"


def affected(d: dict[str, Any]) -> str:
    """The software concerned on this machine: the packages the scanners named, the version installed, who saw it."""
    match = d.get("match") or {}
    names = [str(f).rsplit(" ", 1)[0] for f in d.get("fixes") or []] or [str(match.get("product") or "")]
    names = sorted({n for n in names if n})
    if not names:
        return ""
    versions = [str(v) for v in d.get("affected_versions") or [] if v]
    said = f"<b>{esc(', '.join(names[:5]))}</b>" + (f" and {len(names) - 5} more" if len(names) > 5 else "")
    said += f", installed {esc(', '.join(versions[:3]))}" if versions else ""
    seen = d.get("seen_by") or {}
    seen = {k: str(v)[:10] for k, v in seen.items()} if isinstance(seen, dict) else {}
    by = ", ".join(f"{k} on {v}" for k, v in sorted(seen.items())[:4])
    return f"<p>On this machine: {said}{f' <small>(seen by {esc(by)})</small>' if by else ''}</p>"


def _what(d: dict[str, Any], known: dict[str, Any]) -> str:
    said = known.get("summary") or gist(d.get("description", ""))
    body = f"<p><b>{esc(known['name'])}</b></p>" if known.get("name") else ""
    body += f"<p>{esc(said)}</p>" if said else "<p class='note'>No source describes it yet.</p>"
    body += affected(d)
    if d.get("kev_date_added"):
        body += f"<p class='note'>Exploited: in CISA KEV since {esc(str(d['kev_date_added'])[:10])}.</p>"
    cve = str(d.get("cve_id") or "")
    if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
        body += "<p class='note'>" + _link(f"https://www.cve.org/CVERecord?id={cve}", "CVE record") + " · "
        body += _link(f"https://nvd.nist.gov/vuln/detail/{cve}", "NVD") + "</p>"
    return card("What it is", str(d.get("cve_id") or ""), body, grow="1 1 380px")


def _todo(d: dict[str, Any], known: dict[str, Any]) -> str:
    fixes = [str(f) for f in d.get("fixes") or []]
    items = []
    if fixes:
        shown = "".join(f"<li>{esc(f)}</li>" for f in fixes[:6])
        more = f"<li>… and {len(fixes) - 6} more</li>" if len(fixes) > 6 else ""
        items.append(f"<p><b>Install the fixed version</b>, or a later one:</p><ul>{shown}{more}</ul>")
        how = command(fixes)
        if how:
            items.append(f"<pre>{esc(how)}</pre>")
        if any(KERNEL.match(f) for f in fixes):
            items.append("<p><b>Then restart the machine</b>: until then the old kernel is still the one running.</p>")
    elif known.get("fixed_in"):
        listed = "".join(f"<li>{esc(f)}</li>" for f in known["fixed_in"])
        items.append(f"<p><b>Update to a fixed version</b>, from the CVE record:</p><ul>{listed}</ul>")
    if known.get("solution"):
        items.append(f"<p><b>The vendor says</b>: {esc(gist(known['solution']))}</p>")
    if known.get("workaround"):
        items.append(f"<p><b>Until it is fixed</b>, the vendor's workaround: {esc(gist(known['workaround']))}</p>")
    if known.get("action") and not fixes:
        items.append(f"<p><b>CISA asks</b>: {esc(gist(known['action']))}</p>")
    if not items:
        items.append(
            "<p>A fix exists, but no source names its version: see the vendor's advisory.</p>"
            if d.get("fix_available")
            else "<p><b>No source read names a fix or a workaround.</b> Until one does, reduce who can reach the "
            "machine.</p>"
        )
    found = [_link(x.get("url", ""), x.get("kind", "advisory")) for x in known.get("links") or []]
    if any(found):
        items.append("<p class='note'>" + " · ".join(f for f in found if f) + "</p>")
    items.append("<p class='note'>The decision closes when a new scan no longer sees it.</p>")
    due = (d.get("sla") or {}).get("due") or d.get("due_date")
    return card("What to do", f"due {due}" if due else "", "".join(items), grow="1 1 420px")


def in_short(d: dict[str, Any]) -> str:
    known = d.get("remedy") or {}
    return "<div class='cards'>" + _what(d, known) + _todo(d, known) + "</div>"
