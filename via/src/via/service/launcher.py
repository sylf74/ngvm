# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The launcher of the runs (v0.39.2): `via service launch-runs`, a pod of its own.

It alone holds a right on the cluster, in the tenant's namespace: read the CronJob of the daily run, list
the pods, create a Job. Kubernetes cannot narrow "create a Job" to one Job, so the narrowing is here and
around: no port is open, it takes nothing but one of two words from the watch service (`runs.KINDS`), and
the Job is the CronJob's own, read from the cluster; only two variables of its steps are added.
"""

from __future__ import annotations

import copy
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .client import ServiceError
from .runs import KINDS, RECOMPUTE

ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
KEEP = 7 * 86400  # seconds a finished run stays listed
REQUEST_ID = re.compile(r"^[0-9a-f]{8}$")


class ClusterError(RuntimeError):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class Cluster:
    """The three calls to the Kubernetes API, with the pod's own account."""

    def __init__(self, base: str = "https://kubernetes.default.svc", account: Path = ACCOUNT):
        self.base, self.account = base, account
        self.namespace = (account / "namespace").read_text(encoding="utf-8").strip()
        context = ssl.create_default_context(cafile=str(account / "ca.crt"))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
        )

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        token = (self.account / "token").read_text(encoding="utf-8").strip()  # read each time: it is renewed
        request = urllib.request.Request(  # noqa: S310 - https, the cluster's own address
            f"{self.base}{path}",
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        try:
            with self.opener.open(request, timeout=15) as answer:
                return json.loads(answer.read())
        except urllib.error.HTTPError as exc:
            raise ClusterError(f"the cluster answered {exc.code}", exc.code) from exc
        except (OSError, ValueError) as exc:
            raise ClusterError(f"the cluster cannot be reached ({exc})") from exc

    def running(self) -> str:
        """The pod of the daily run going on, whoever started it, or ""."""
        found = self.call(
            "GET", f"/api/v1/namespaces/{self.namespace}/pods?labelSelector=app.kubernetes.io%2Fcomponent%3Ddaily"
        )
        for pod in found.get("items") or []:
            if (pod.get("status") or {}).get("phase") in ("Pending", "Running"):
                return str(pod["metadata"]["name"])
        return ""

    def cronjob(self, name: str) -> dict[str, Any]:
        return self.call("GET", f"/apis/batch/v1/namespaces/{self.namespace}/cronjobs/{name}")

    def create(self, job: dict[str, Any]) -> None:
        self.call("POST", f"/apis/batch/v1/namespaces/{self.namespace}/jobs", job)


def job_of(cronjob: dict[str, Any], request: dict[str, Any]) -> dict[str, Any]:
    """The Job of a request: the CronJob's template as it is, and who asked for what in its steps."""
    kind, rid = request.get("kind"), str(request.get("id", ""))
    if kind not in KINDS or not REQUEST_ID.match(rid):
        raise ClusterError("request not understood")
    template = copy.deepcopy(cronjob["spec"]["jobTemplate"])
    spec = template["spec"]
    spec["ttlSecondsAfterFinished"] = KEEP
    # No pod of a run is alive when this job is made: a lock left on the volume is a killed run's.
    added = [{"name": "NGVM_RUN_BY", "value": str(request.get("by", ""))[:120]}, {"name": "NGVM_LOCK", "value": "free"}]
    if kind == RECOMPUTE:
        added.append({"name": "NGVM_RUN_FROM", "value": "detect"})
    pod = spec["template"]["spec"]
    for container in [*(pod.get("initContainers") or []), *(pod.get("containers") or [])]:
        container["env"] = [*(container.get("env") or []), *added]
    meta = cronjob["metadata"]
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": f"{meta['name'][:50]}-ask-{rid}",
            "labels": (template.get("metadata") or {}).get("labels") or {},
            "annotations": {"cronjob.kubernetes.io/instantiate": "manual"},
            "ownerReferences": [
                {"apiVersion": "batch/v1", "kind": "CronJob", "name": meta["name"], "uid": meta["uid"]}
            ],
        },
        "spec": spec,
    }


def once(service: Any, cluster: Any, cronjob: str) -> str:
    """One pass: the run seen, the request taken, its Job made; the name of the Job, or ""."""
    request = service.poll_run({"running": cluster.running()}).get("request")
    if not request:
        return ""
    try:
        job = job_of(cluster.cronjob(cronjob), request)
        try:
            cluster.create(job)
        except ClusterError as exc:
            if exc.status != 409:  # it exists: this request was carried out, its answer was lost
                raise
        name = job["metadata"]["name"]
        result = {"id": request.get("id"), "job": name}
    except (ClusterError, KeyError) as exc:
        name, result = "", {"id": request.get("id"), "error": str(exc)}
        print(f"WARN run {request.get('id')} not started: {exc}", file=sys.stderr, flush=True)
    service.poll_run({"running": name, "result": result})
    return name


def loop(service: Any, cluster: Any, cronjob: str, every: int, passes: int = 0) -> None:
    """`passes`: 0, for ever. A service or a cluster that does not answer is said once, and tried again."""
    said, count = "", 0
    while True:
        try:
            name = once(service, cluster, cronjob)
            if name:
                print(f"run started: {name}", flush=True)
            if said:
                print("reached again", flush=True)
            said = ""
        except (ServiceError, ClusterError) as exc:
            if str(exc) != said:
                print(f"WARN {exc}: tried again every {every} s", file=sys.stderr, flush=True)
            said = str(exc)
        count += 1
        if passes and count >= passes:
            return
        time.sleep(every)
