# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""An example tenant for the guided interface (v0.35.0): the run, its services and their answers, with
invented names. Used by `test_v0350.py`, and to look at the pages:

    python -m tests.guided_demo <folder>    writes the pages as files
"""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path
from urllib.parse import unquote

import httpx

from ngvm.service import TokenSet
from verdict.service.index import QueryError, RunIndex
from verdict.service.tools import Tools

NOW = dt.datetime.now(dt.UTC)
DAY = NOW.date()
HOSTS = {
    "gw-01": ("open", "dmz", "high", "reverse proxy"),
    "gw-02": ("open", "dmz", "high", "reverse proxy"),
    "gw-03": ("controlled", "staging", "medium", "reverse proxy, staging"),
    "vpn-01": ("open", "dmz", "high", "VPN gateway"),
    "db-01": ("controlled", "data", "high", "customers' database"),
    "db-02": ("controlled", "data", "medium", "reporting database"),
    "ws-17": ("small", "office", "low", "workstation"),
}


def row(cve, host, level, product, *, ssvc="", exploitation="none", kev=False, epss=0.01, cvss=7.5, due=None,
        fixes=(), raised=(), text="", automatable="no", impact="partial", **more):  # fmt: skip
    exposure, zone, mission, about = HOSTS[host]
    return {
        "cve_id": cve, "asset_id": host, "asset_id_full": f"host:{host}.example.org", "asset_description": about,
        "delivery_decision": level, "ssvc_decision": ssvc or {"ACT": "act", "ATTEND": "attend"}.get(level, "track"),
        "bod_timeline": {"ACT": "3 days", "ATTEND": "14 days"}.get(level, "next upgrade"),
        "in_kev": kev, "epss": epss, "cvss": {"score": cvss}, "exposure": exposure, "exposure_source": "rule",
        "zone": zone, "owner": "network team" if zone == "dmz" else "data team",
        "exploitation": {"value": exploitation, "source": "kev" if kev else "cisa-adp"},
        "automatable": {"value": automatable, "source": "cisa-adp"},
        "technical_impact": {"value": impact, "source": "cvss-heuristic"},
        "mission_wellbeing": {"value": mission, "source": "asset-profile"},
        "match": {"vendor": product[0], "product": product[1]}, "description": text, "fixes": list(fixes),
        "escalations": list(raised), "reasons": [], "first_seen": (DAY - dt.timedelta(days=1)).isoformat(),
        "cve_published": (DAY - dt.timedelta(days=4)).isoformat(), "cve_updated": (DAY).isoformat(),
        "sla": {"priority": "P1", "rank": 0, "due": (DAY + dt.timedelta(days=due)).isoformat()} if due is not None
        else None,
        **more,
    }  # fmt: skip


EPSS_UP = {"rule": "epss", "from": "ATTEND", "to": "ACT", "value": 0.31, "range": [0.1, 0.2]}
PROXY = ("example", "reverse_proxy")
PROXY_TEXT = (
    "A flaw in the request parser of Example Reverse Proxy before 1.27.4 lets a remote attacker run code on the "
    "proxy without signing in, by sending a crafted header."
)


def rows() -> list[dict]:
    out = [
        row("CVE-2026-0001", h, "ACT", PROXY, exploitation="active", kev=True, epss=0.94, cvss=9.8, due=2,
            automatable="yes", impact="total", fixes=["reverse-proxy 1.27.4"], text=PROXY_TEXT,
            kev_date_added=(DAY - dt.timedelta(days=2)).isoformat(), cwes=["CWE-787"])
        for h in ("gw-01", "gw-02")
    ]  # fmt: skip
    out += [
        row("CVE-2026-0001", "gw-03", "ATTEND", PROXY, exploitation="active", kev=True, epss=0.94, cvss=9.8, due=9,
            automatable="yes", impact="total", fixes=["reverse-proxy 1.27.4"], text=PROXY_TEXT),
        row("CVE-2026-0002", "vpn-01", "ACT", ("example", "vpn"), ssvc="attend", exploitation="poc", epss=0.31,
            cvss=8.1, due=3, raised=[EPSS_UP], text="An authentication bypass in the portal of Example VPN."),
        row("CVE-2026-0003", "db-01", "ACT", ("example", "database_server"), exploitation="poc", cvss=8.8, due=5,
            impact="total", fixes=["database-server 16.5"], text="A privilege escalation in Example Database Server."),
        row("CVE-2026-0003", "db-02", "ACT", ("example", "database_server"), exploitation="poc", cvss=8.8, due=6,
            impact="total", fixes=["database-server 16.5"], text="A privilege escalation in Example Database Server.",
            needs_review=True),
        row("CVE-2026-0004", "db-01", "ACT", ("example", "mailer"), due=1, text="Already in the hands of its team."),
        row("CVE-2026-0005", "gw-03", "ACT", ("example", "console"), due=1, text="Accepted until the migration.",
            risk_accepted={"id": "RA-2026-001", "approver": "CISO"}),
    ]  # fmt: skip
    out += [row(f"CVE-2026-1{i:03d}", "db-02", "ATTEND", ("example", "library"), due=12) for i in range(11)]
    out += [row(f"CVE-2026-2{i:03d}", "ws-17", "TRACK", ("example", "office_suite")) for i in range(240)]
    return out


WAY_IN = {
    "gw-01": ("service", "https on 443", "published on the internet", "censys"),
    "gw-02": ("service", "https on 443", "published on the internet", "censys"),
    "vpn-01": ("endpoint", "VPN portal", "declared by the client", "flows"),
}
PATHS = [  # v0.37.0: two NGVM computed, one a tool found (its second step an identity, not a host)
    {"name": "gw-01 → db-01", "source": "ngvm", "entry": "gw-01", "target": "db-01", "length": 2, "score": "",
     "zones": ["dmz", "app", "data"], "members": {1: ("gw-01", "entry"), 2: ("db-01", "target")}},
    {"name": "gw-02 → db-01", "source": "ngvm", "entry": "gw-02", "target": "db-01", "length": 2, "score": "",
     "zones": ["dmz", "app", "data"], "members": {1: ("gw-02", "entry"), 2: ("db-01", "target")}},
    {"name": "vpn-01 → db-02", "source": "ngvm", "entry": "vpn-01", "target": "db-02", "length": 2, "score": "",
     "zones": ["dmz", "data"], "members": {1: ("vpn-01", "entry"), 2: ("db-02", "target")}},
    {"name": "APA-0017", "source": "tenable-apa", "entry": "gw-01", "target": "db-02", "length": 4, "score": 8.7,
     "members": {1: ("gw-01", "entry"), 3: ("ws-17", "pivot"), 4: ("db-02", "target")}},
]  # fmt: skip


def document(language: str = "en") -> dict:
    assets = [{"id": f"host:{h}.example.org", "name": h, "exposure": e, "zone": z} for h, (e, z, _, _) in HOSTS.items()]
    assets[0]["chokepoint"] = {"paths": 7, "targets": ["db-01", "db-02"], "must_pass": ["db-01"], "sources": ["ngvm"]}
    assets[3]["chokepoint"] = {"paths": 2, "targets": ["db-02"], "must_pass": [], "sources": ["ngvm"]}
    by = {a["name"]: a for a in assets}
    seen = (DAY - dt.timedelta(days=1)).isoformat()
    for name, (kind, label, via, source) in WAY_IN.items():  # v0.37.0: how each is reached
        by[name]["exposure_path"] = [
            {"node": "internet", "kind": "internet", "label": "Internet", "via": "", "source": "", "seen": ""},
            {"node": f"{name}:443", "kind": kind, "label": label, "via": via, "source": source, "seen": seen},
            {"node": by[name]["id"], "kind": "host", "label": name, "via": "runs on", "source": "cyberwatch",
             "seen": seen},
        ]  # fmt: skip
    for path in PATHS:
        for position, (name, role) in path["members"].items():
            entry = {k: v for k, v in path.items() if k != "members"}
            by[name].setdefault("attack_paths", []).append({**entry, "position": position, "role": role})
    return {"client": {"id": "lab", "name": "Lab", "language": language}, "cve_count": 260, "rows": rows(),
            "network": [{"from": "internet", "to": "dmz", "ports": ["443/tcp"], "seen": True},
                        {"from": "internet", "to": "staging", "ports": ["443"], "seen": False},
                        {"from": "dmz", "to": "data", "ports": ["5432"], "seen": False},
                        {"from": "office", "to": "data", "ports": ["any port"], "seen": False}],
            "assets": assets, "not_affected": [], "errors": []}  # fmt: skip


def at(hours: float = 0, minutes: float = 0) -> str:
    return (NOW - dt.timedelta(hours=hours, minutes=minutes)).isoformat(timespec="seconds")


STEPS = [("collect", 180), ("via", 240), ("detect", 120), ("assets", 60), ("triage", 720), ("inventory", 60),
         ("publish", 120), ("dispatch", 60)]  # fmt: skip


def progress(failed: str = "") -> dict:
    begun, steps = NOW - dt.timedelta(minutes=40), []
    for name, seconds in STEPS:
        end = begun + dt.timedelta(seconds=seconds)
        steps.append({"step": name, "state": "done", "seconds": seconds, "started_at": begun.isoformat(),
                      "ended_at": end.isoformat()})  # fmt: skip
        begun = end
        if name == failed:
            steps[-1].update(state="failed", summary=["ERROR the cache <is> full"])
            break
    else:
        steps[-1].update(state="partial", summary=["2 tickets wait for the ITSM to answer: sent by the next run"])
    return {"runs": [{"run": "r1", "run_started_at": steps[0]["started_at"], "steps": steps}]}


class Demo:
    """The services of the example tenant, behind one transport; `down` names those that do not answer."""

    def __init__(self, language: str = "en", down: tuple[str, ...] = (), failed: str = ""):
        self.receipt = {"id": "r1", "generated_at": at(minutes=20)}
        self.index = RunIndex(self.receipt, document(language))
        self.down, self.failed = down, failed
        self.tickets = [
            {"key": "db-01 / mailer 3", "state": "sent", "due": DAY.isoformat(), "finding_ids": [
                next(i for i in self.index.by_id if "CVE-2026-0004" in i)],
             "external": {"ref": "R-000042", "url": "https://itsm.example.org/R-000042"}},
            *({"key": f"ws-17 / office {i}", "state": "in-progress", "due": (DAY + dt.timedelta(days=i)).isoformat(),
               "finding_ids": [], "external": {}} for i in range(7)),
        ]  # fmt: skip

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host.split(".")[0], unquote(request.url.path)
        if host in self.down:
            raise httpx.ConnectError("down", request=request)
        rest, query = path.split("/lab/", 1)[-1], dict(request.url.params)
        if host == "verdict":
            return self._verdict(rest, query)
        answers = {
            "via/status": {"version": "x", "last_passage": at(minutes=33), "alerts_last_24h": 2},
            "detect/status": {"version": "x", "collectors": [{"id": "lan", "sources": [
                {"source": s, "last_received_at": at(hours=h), "age_hours": h, "stale": h > 24}
                for s, h in (("ssh", 1), ("cyberwatch", 2), ("openvas", 5), ("trivy", 30))]}]},
            "dispatch/tickets": {"mode": "live", "total": len(self.tickets), "items": self.tickets},
        }  # fmt: skip
        if host == "intel" and path == "/v1/records/new":
            return httpx.Response(200, json={"total": 12})
        found = answers.get(f"{host}/{rest}")
        return httpx.Response(200, json=found) if found else httpx.Response(404, json={"detail": "no"})

    def _verdict(self, rest: str, query: dict) -> httpx.Response:
        query.pop("run", None)
        idx = self.index
        if rest == "runs":
            act = [2, 2, 3, 2, 4, 5, 5]
            return httpx.Response(200, json={"items": [
                {"id": f"r{n}", "generated_at": at(hours=24 * n, minutes=20),
                 "counts": {"ACT": act[-1 - n], "ATTEND": 12 + n, "TRACK": 240}} for n in range(7)]})  # fmt: skip
        if rest == "progress":
            return httpx.Response(200, json=progress(self.failed))
        try:
            if rest.startswith("review-queue/"):
                out = idx.review_item(rest.split("/", 1)[1])
            elif rest.startswith("assets/") and rest.endswith("/exposure"):
                out = idx.exposure_path(rest[len("assets/") : -len("/exposure")])
            elif rest.startswith("decisions/"):
                out = idx.decision(rest.split("/", 1)[1])
            else:
                read = {"summary": lambda q: idx.summary(), "review-queue": idx.review_queue,
                        "decisions": idx.decisions, "assets": idx.assets, "triage-graph": idx.triage_graph,
                        "exposure-graph": idx.exposure_graph, "attack-paths": idx.attack_paths,
                        "status": lambda q: {"version": "x"}}  # fmt: skip
                out = read[rest](query) if rest in read else None
        except QueryError as exc:
            return httpx.Response(400, json={"detail": str(exc)})
        return httpx.Response(200, json=out) if out is not None else httpx.Response(404, json={"detail": "not found"})


def tools(demo: Demo, **kw) -> Tools:
    urls = {f"{s}_{k}": v for s in ("via", "detect", "dispatch", "intel")
            for k, v in (("url", f"http://{s}.example"), ("token", "t"))}  # fmt: skip
    given = {
        **urls, "review_url": "https://alerts.example.org", "remediation_url": "https://dispatch.example.org/remediate",
        "timezone": "Europe/Paris", "links": [{"name": "Grafana", "url": "https://grafana.example.org"},
                                              {"name": "Chat", "url": "https://chat.example.org"}], **kw,
    }  # fmt: skip
    return Tools("lab", TokenSet({}), "http://verdict.example", "t", transport=httpx.MockTransport(demo), **given)


def main(folder: str) -> None:
    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    who = "ada.lovelace@example.org"
    for lang in ("en", "fr"):
        t = tools(Demo(lang))
        pages = {"today": t.home_page(who), "run": t.page(who), "decision": t.decision_page(who, {"level": "ACT"}),
                 "exposure": t.exposure_page(who, {}), "reports": t.reports_page(who, {})}  # fmt: skip
        pages |= {f"review-{n}": t.review_page(who, {"cve": "CVE-2026-0001", "step": str(n)}) for n in (1, 2, 3, 4)}
        pages["review-raised"] = t.review_page(who, {"cve": "CVE-2026-0002", "step": "3"})
        for name, query in (("paths", {}), ("paths-asset", {"asset": "gw-01"}), ("paths-target", {"target": "db-02"}),
                            ("paths-assumed", {"asset": "gw-03"})):  # fmt: skip
            pages[name] = t.paths_page(who, query)[1].decode("utf-8")
        for name, text in pages.items():
            (out / f"{name}-{lang}.html").write_text(text, encoding="utf-8")
        _, svg, _ = t.paths_page(who, {"asset": "gw-01", "download": "kill-0"})
        (out / f"kill-{lang}.svg").write_bytes(svg)


if __name__ == "__main__":
    main(sys.argv[1])
