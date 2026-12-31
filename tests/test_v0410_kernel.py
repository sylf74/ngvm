# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.41.0: the flaws of a kernel are those of the kernel that runs, not of every kernel installed."""

import json
import subprocess

import pytest

from detect.kernel import KERNEL, parse_kernel
from detect.scanners import Target, parse_dnf_updateinfo, stream_trivy

HOST = Target(name="host01", kind="host", fqdn="host01.example.org")
OLD, NEW = "5.14.0-687.65.1.el9_8", "5.14.0-741.38.1.el9_9"
CVE = "CVE-2099-0001"


def _trivy(tmp_path, rows):
    vulns = [{"VulnerabilityID": c, "PkgName": p, "InstalledVersion": v, "FixedVersion": NEW} for c, p, v in rows]
    doc = {"SchemaVersion": 2, "Metadata": {"OS": {"Family": "rocky", "Name": "9.9"}},
           "Results": [{"Target": "host01", "Vulnerabilities": vulns}]}  # fmt: skip
    path = tmp_path / "host01.json"
    path.write_text(json.dumps(doc))
    return path


def test_the_previous_kernel_kept_beside_the_new_one(tmp_path):
    path = _trivy(tmp_path, [(CVE, "kernel", OLD), (CVE, "kernel-core", OLD), (CVE, "kernel-modules-core", OLD),
                             ("CVE-2099-0002", "kernel-core", NEW), ("CVE-2099-0003", "kernel-tools", OLD),
                             ("CVE-2099-0004", "openssl", "1:3.2.2-6.el9")])  # fmt: skip
    running = parse_kernel(f"running\t{NEW}.x86_64\npackage\t{NEW}\n")
    d = stream_trivy(path, "acme", HOST, running=running)
    assert sorted(f.cve_id for f in d.findings) == ["CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004"]
    assert d.skipped == {"kernel installed, not running": 3}


@pytest.mark.parametrize(
    "said",
    [
        f"running\t{OLD}.x86_64\npackage\t{OLD}\n",  # updated, not restarted: the old kernel still runs
        "running\t6.1.0-custom\n",  # a kernel built by hand: no package is known to run, nothing is set aside
        "",  # not read
    ],
)
def test_what_runs_or_may_run_is_counted(tmp_path, said):
    d = stream_trivy(_trivy(tmp_path, [(CVE, "kernel-core", OLD)]), "acme", HOST, running=parse_kernel(said))
    assert [f.cve_id for f in d.findings] == [CVE] and not d.skipped


def test_debian_and_ubuntu_name_the_kernel_in_the_package():
    running = parse_kernel("running\t5.15.0-119-generic\npackage\t5.15.0-119.129\n")
    assert running.idle("linux-image-5.15.0-91-generic", "5.15.0-91.101")
    assert running.idle("linux-headers-5.15.0-91", "5.15.0-91.101")
    assert not running.idle("linux-image-5.15.0-119-generic", "5.15.0-119.129")
    assert not running.idle("linux-headers-5.15.0-119", "5.15.0-119.129")
    assert not running.idle("linux-image-generic", "5.15.0.119.119") and not running.idle("linux-libc-dev", "5.15.0")


def test_a_fix_installed_with_dnf_counts_after_the_restart():
    said = (
        f"running\t{OLD}.x86_64\npackage\t{OLD}\n"
        f"installed\t{CVE} Important/Sec. kernel-core-{NEW}.x86_64\n"
        "installed\tCVE-2099-0009 Important/Sec. kernel-core-5.14.0-600.1.1.el9_8.x86_64\n"  # in the one running
        "installed\tRLSA-2099:1 Important/Sec. kernel-core-5.14.0-741.38.1.el9_9.x86_64\n"
    )
    running = parse_kernel(said)
    assert running.pending == ((CVE, NEW),)
    [f] = parse_dnf_updateinfo("", "acme", HOST, running=running).findings
    [o] = f.observations
    assert (f.cve_id, o.installed_version, o.fixed_version, o.source_status) == (CVE, OLD, NEW, "restart")
    after = parse_kernel(said.replace(OLD, NEW))
    assert after.pending == () and parse_dnf_updateinfo("", "acme", HOST, running=after).findings == []


def test_the_command_runs(tmp_path):
    """With an rpm host's tools played by scripts: the release, its package, the advisories waiting."""
    tools = {
        "uname": f"echo {OLD}.x86_64",
        "rpm": f'case "$*" in *--last*) echo "kernel-core-{NEW}.x86_64 Wed";; *kernel-core-{OLD}*) echo {OLD};; '
        "*) exit 1;; esac",
        "dnf": f'echo "{CVE} Important/Sec. kernel-core-{NEW}.x86_64"',
        "nice": 'shift 2; exec "$@"',
        "ionice": 'shift 1; exec "$@"',
    }  # fmt: skip
    for name, body in tools.items():
        path = tmp_path / name
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    out = subprocess.run(["sh", "-c", KERNEL], capture_output=True, text=True, env=env, check=True).stdout
    running = parse_kernel(out)
    assert (running.version, running.pending) == (OLD, ((CVE, NEW),))
