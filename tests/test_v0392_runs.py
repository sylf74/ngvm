# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.39.2: a run asked from the pages: the request, the page of the validators, the launcher; the lock of a
killed run; the steps of the chart, run for real with commands of the test."""

import datetime as dt
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from ngvm import progress
from verdict.service import supervision
from via.service import launcher, runs
from via.service.review import Denied, Review
from via.service.store import WatchStore

ROOT = Path(__file__).resolve().parents[1]
NOW = dt.datetime(2026, 12, 30, 12, 0, tzinfo=dt.UTC)
WHO = "ada.lovelace@example.org"


def _doc(running=""):
    doc = {}
    assert runs.poll(doc, {"running": running}, NOW) is None
    return doc


def test_a_request_is_taken_once():
    doc = _doc()
    asked = runs.ask(doc, "recompute", WHO, NOW)
    with pytest.raises(runs.Refused, match="just asked"):
        runs.ask(doc, "full", WHO, NOW)
    assert runs.poll(doc, {"running": ""}, NOW) == asked
    assert runs.poll(doc, {"running": "", "result": {"id": "00000000", "job": "x"}}, NOW) == asked  # another's
    assert runs.poll(doc, {"running": "pod", "result": {"id": asked["id"], "job": "j"}}, NOW) is None
    assert doc["pending"] is None and doc["history"][0]["job"] == "j" and doc["history"][0]["by"] == WHO
    with pytest.raises(runs.Refused, match="going on"):
        runs.ask(doc, "full", WHO, NOW)


def test_what_is_refused():
    with pytest.raises(runs.Refused, match="does not answer"):
        runs.ask({}, "full", WHO, NOW)
    with pytest.raises(runs.Refused, match="does not answer"):
        runs.ask(_doc(), "full", WHO, NOW + dt.timedelta(minutes=5))
    with pytest.raises(runs.Refused, match="Unknown"):
        runs.ask(_doc(), "publish", WHO, NOW)
    doc = _doc()
    runs.ask(doc, "full", WHO, NOW)
    later = NOW + dt.timedelta(minutes=11)
    assert runs.poll(doc, {"running": ""}, later) is None and "in time" in doc["history"][0]["error"]


CRON = {
    "metadata": {"name": "ngvm-acme-daily", "uid": "u1"},
    "spec": {"jobTemplate": {"metadata": {"labels": {"a": "b"}}, "spec": {"backoffLimit": 0, "template": {"spec": {
        "initContainers": [{"name": "collect", "env": [{"name": "X", "value": "1"}]}],
        "containers": [{"name": "publish"}]}}}}},
}  # fmt: skip


class Service:
    def __init__(self, doc):
        self.doc = doc

    def poll_run(self, report):
        return {"request": runs.poll(self.doc, report)}


class Cluster:
    def __init__(self, seen="", status=0):
        self.seen, self.status, self.jobs = seen, status, []

    def running(self):
        return self.seen

    def cronjob(self, name):
        assert name == "ngvm-acme-daily"
        return CRON

    def create(self, job):
        if self.status:
            raise launcher.ClusterError(f"the cluster answered {self.status}", self.status)
        self.jobs.append(job)


def _asked(kind="full"):
    doc = {}
    runs.poll(doc, {"running": ""})
    return doc, runs.ask(doc, kind, WHO)


def test_the_launcher_makes_the_job_of_the_cronjob():
    doc, asked = _asked("recompute")
    cluster = Cluster()
    assert launcher.once(Service(doc), cluster, "ngvm-acme-daily") == f"ngvm-acme-daily-ask-{asked['id']}"
    (job,) = cluster.jobs
    pod = job["spec"]["template"]["spec"]
    env = {e["name"]: e["value"] for e in pod["initContainers"][0]["env"]}
    assert env == {"X": "1", "NGVM_RUN_BY": WHO, "NGVM_LOCK": "free", "NGVM_RUN_FROM": "detect"}
    assert "NGVM_RUN_FROM" in {e["name"] for e in pod["containers"][0]["env"]}
    assert job["metadata"]["ownerReferences"][0]["uid"] == "u1" and len(job["metadata"]["name"]) <= 63
    assert "env" not in CRON["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
    assert doc["history"][0]["job"] == job["metadata"]["name"]


def test_the_launcher_waits_a_run_and_says_a_refusal(capsys):
    doc, _ = _asked()
    busy = Cluster(seen="ngvm-acme-daily-1")
    assert launcher.once(Service(doc), busy, "ngvm-acme-daily") == "" and not busy.jobs and doc["pending"]
    runs.poll(doc, {"running": ""})
    assert launcher.once(Service(doc), Cluster(status=403), "ngvm-acme-daily") == ""
    assert "403" in doc["history"][0]["error"] and "not started" in capsys.readouterr().err
    doc, _ = _asked()  # made before, its answer lost: not an error, not a second run
    assert launcher.once(Service(doc), Cluster(status=409), "ngvm-acme-daily") and doc["history"][0]["job"]
    with pytest.raises(launcher.ClusterError):
        launcher.job_of(CRON, {"id": "../../x", "kind": "full"})
    with pytest.raises(launcher.ClusterError):
        launcher.job_of(CRON, {"id": "0a1b2c3d", "kind": "sh"})


def test_the_page(tmp_path):
    store = WatchStore(tmp_path)
    r = Review("acme", store, b"k" * 32, {"readers"}, {"validators"}, "https://alerts.example.org", launcher=True)
    assert "does not answer" in r.run_page(WHO, True)
    store.update_run_requests("acme", lambda d: runs.poll(d, {"running": ""}))
    assert " disabled" not in r.run_page(WHO, True) and "for the validators" in r.run_page("bob", False)
    assert r.run_page("bob", False).count(" disabled>") == 2
    form = {"kind": ["recompute"], "token": [r.token(WHO, "start-run")]}
    with pytest.raises(Denied):
        r.ask_run(WHO, form, {"Origin": "https://evil.example.net"})
    with pytest.raises(Denied):
        r.ask_run("bob", form, {"Origin": "https://alerts.example.org"})
    r.ask_run(WHO, form, {"Origin": "https://alerts.example.org"})
    assert store.run_requests("acme")["pending"]["kind"] == "recompute"
    with pytest.raises(runs.Refused):
        r.ask_run(WHO, form, {"Origin": "https://alerts.example.org"})
    with pytest.raises(Denied):
        Review("acme", store, b"k" * 32, set(), {"v"}, "https://alerts.example.org").run_page(WHO, True)


def test_the_launcher_and_the_page_through_the_service(tmp_path, backend):
    """The request goes through the watch service, in files and in PostgreSQL alike."""
    from ngvm.service import Problem, TokenSet, digest
    from via.service.server import WatchService

    from .test_v0160 import READ, RUN, TENANT, watch_store

    store = watch_store(tmp_path, backend)
    service = WatchService(TENANT, TokenSet({"run": [digest(RUN)], "read": [digest(READ)]}), store)
    assert service.poll_run(TENANT, RUN, b'{"running": ""}', False) == {"request": None}
    asked = store.update_run_requests(TENANT, lambda d: runs.ask(d, "full", WHO))
    assert service.poll_run(TENANT, RUN, b"{}", False)["request"] == asked
    with pytest.raises(Problem):
        service.poll_run(TENANT, READ, b"{}", False)


def test_the_run_page_leads_there_and_says_what_was_reused():
    step = {"step": "collect", "state": "reused", "collected_at": "2026-12-30T08:15:00+00:00", "asked_by": WHO}
    html = supervision.page({"tenant": "acme", "run": {"state": "done", "steps": [step]}}, launcher=True)
    assert html.index("href='/start-run'") > html.index("Beside the chain")  # the last thing of the page
    assert "of the run of" in html and f"asked by {WHO}" in html
    assert "/start-run" not in supervision.page({"tenant": "acme", "run": {}})


def test_the_progress_of_a_step_reused(tmp_path, monkeypatch):
    monkeypatch.setenv("NGVM_RUN_FROM", "detect")
    monkeypatch.setenv("NGVM_RUN_BY", WHO)
    kept = tmp_path / "collected"
    kept.write_text("1798628215\n")
    for step in ("via", "assets"):
        progress.main(["end", "--step", step, "--dir", str(tmp_path), "--collected-file", str(kept)])
    via, assets = progress.load(tmp_path / "02-via.json"), progress.load(tmp_path / "04-assets.json")
    assert via["state"] == "reused" and via["collected_at"].startswith("2026-12-30T10:56") and via["asked_by"] == WHO
    assert assets["state"] == "done"


# -- the scripts of the chart, run by sh ---------------------------------------------------------------------
def _step(name: str) -> str:
    text = (ROOT / "deploy/charts/ngvm-tenant/templates/cronjob-daily.yaml").read_text()
    body = text.split(f'define "ngvm-tenant.step.{name}" -}}}}\n', 1)[1].split("{{- end -}}", 1)[0]
    beat = re.search(r"      ngvm_beat\(\) \{.*?ngvm_alive\(\)[^\n]*\n", text, re.S).group(0)
    body = body.split('{{- if eq .Values.collect.mode "intake" }}')[0]
    body = body.replace("{{ .Values.daily.activeDeadlineSeconds }}", "21600")
    body = re.sub(r"\{\{[^}]*\}\}", "", body)
    return beat + body + "\necho WENT-ON\n"


def _run(data: Path, **env) -> subprocess.CompletedProcess:
    script = _step("collect").replace("/data/", f"{data}/")
    return subprocess.run(["sh", "-ec", script], capture_output=True, text=True, timeout=20,
                          env={"PATH": os.environ["PATH"], "HOSTNAME": "pod-2", **env})  # fmt: skip


def _lock(data: Path, age: int, beat: int | None) -> None:
    lock = data / ".ngvm-run"
    lock.mkdir(parents=True)
    (lock / "pod").write_text("pod-1\n")
    (lock / "started").write_text(f"{int(time.time()) - age}\n")
    if beat is not None:
        (lock / "beat").write_text(f"{int(time.time()) - beat}\n")


@pytest.mark.parametrize(
    ("beat", "env", "goes_on"),
    [(10, {}, False), (10, {"NGVM_LOCK": "free"}, False), (300, {}, False), (300, {"NGVM_LOCK": "free"}, True),
     (1000, {}, True), (None, {}, False), (None, {"NGVM_LOCK": "free"}, True)],
    ids=["alive", "alive-asked", "maybe", "dead-asked", "dead", "old-version", "old-version-asked"],
)  # fmt: skip
def test_the_lock_of_a_killed_run(tmp_path, beat, env, goes_on):
    _lock(tmp_path, 1200, beat)
    got = _run(tmp_path, **env)
    assert ("WENT-ON" in got.stdout) is goes_on, got.stdout + got.stderr
    assert (got.returncode == 0) is goes_on and ("Another run holds" in got.stdout) is not goes_on
    if goes_on:
        assert (tmp_path / ".ngvm-run/pod").read_text() == "pod-2\n" and "taken over" in got.stdout


def test_the_exposure_page_says_when_the_run_was():
    from verdict.service.exposure import _run_said

    assert _run_said({"id": "x", "generated_at": "2026-12-30T08:34:08+00:00"}).startswith("2026-12-30")
    assert _run_said("") == "" and _run_said({}) == ""


def test_recompute_keeps_the_collection(tmp_path):
    work = tmp_path / "work"
    (work / "detect").mkdir(parents=True)
    (work / "detect/x.json").write_text("{}")
    got = _run(tmp_path, NGVM_RUN_FROM="detect")
    assert got.returncode == 1 and "no whole collection" in got.stdout  # never one cut short
    for f in ("records.json", ".collected"):
        (work / f).write_text("1798628215\n")
    shutil.rmtree(tmp_path / ".ngvm-run")
    got = _run(tmp_path, NGVM_RUN_FROM="detect", NGVM_LOCK="free")
    assert got.returncode == 0 and "2026-12-30 10:56 UTC" in got.stdout and "WENT-ON" not in got.stdout
    assert (work / "detect/x.json").exists() and (work / ".collected").exists()
