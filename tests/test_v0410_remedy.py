# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.41.0: a decision starts with what the vulnerability is and what to do about it."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ngvm.models import AffectedEntry, VulnRecord
from verdict.remedies import gather, remedy
from verdict.service.remedypages import command, gist, in_short
from via.intel.record import parse_record

ROOT = Path(__file__).resolve().parents[1]
CVE = "CVE-2099-0001"
KERNEL = """In the Linux kernel, the following vulnerability has been resolved:

net: example: free the program after a grace period.

A reproducer was reported below.

[0]:
BUG: unable to handle page fault for address: ffffc9000051e004
Call Trace: <TASK> example_run+0x1"""


def _record(**more):
    versions = [{"version": "1.0", "status": "affected", "lessThan": "1.4"},
                {"version": "0", "status": "affected", "lessThan": "18fc650ccd7f"},
                {"version": "2.0", "status": "unaffected", "lessThan": "2.1"}]  # fmt: skip
    refs = [{"url": "https://git.example/patch", "tags": ["patch"]},
            {"url": "https://vendor.example/advisory", "tags": ["vendor-advisory"]},
            {"url": "http://plain.example/x", "tags": ["patch"]}, {"url": "https://blog.example/x"}]  # fmt: skip
    affected = [AffectedEntry("Example", "RT-100", versions, "unaffected", [], "cna")]
    return VulnRecord(CVE, "PUBLISHED", "2099-01-01", KERNEL, [], [], affected, None, None, refs, **more)


def test_the_vendor_s_words_are_kept_from_the_record():
    facts = parse_record(json.loads((ROOT / "tests/fixtures/cves/CVE-2024-3400.json").read_text()))
    assert "upgrade to a fixed version" in facts.solution and "Threat ID" in facts.workaround
    assert "\n" not in facts.solution
    known = remedy(facts)
    assert known["links"][0]["kind"] == "vendor advisory" and known["solution"]


def test_what_is_kept_of_a_record():
    known = remedy(_record(kev={"shortDescription": "In plain words.", "requiredAction": "Apply updates."}))
    assert known["fixed_in"] == ["RT-100: 1.4"]  # neither a commit nor an unaffected range
    assert [x["kind"] for x in known["links"]] == ["vendor advisory", "patch"]  # https only, the advisory first
    assert known["summary"] == "In plain words." and "solution" not in known


def test_once_per_cve_and_only_for_what_is_to_act_on():
    rows = [SimpleNamespace(cve_id=c, delivery_decision=d) for c, d in
            ((CVE, "ACT"), (CVE, "TRACK"), ("CVE-2099-0002", "TRACK"), ("CVE-2099-0003", "ATTEND"))]  # fmt: skip
    assert list(gather(rows, {CVE: _record(), "CVE-2099-0002": _record()})) == [CVE]


def test_the_gist_of_a_kernel_s_report():
    said = gist(KERNEL)
    assert said == "net: example: free the program after a grace period. A reproducer was reported below."
    long = gist("One sentence that says it. " * 40)
    assert len(long) <= 420 and long.endswith(".")


@pytest.mark.parametrize(
    ("fixes", "said"),
    [
        (["kernel 5.14.0-611.el9", "kernel-core 5.14.0-611.el9"], "sudo dnf upgrade 'kernel*'"),
        (["openssl 1:3.2.2-6.el9_5"], "sudo dnf upgrade openssl"),
        (["libssl3 3.0.2-0ubuntu1.18"], "sudo apt update && sudo apt install --only-upgrade libssl3"),
        (["requests 2.32.0"], ""),  # a library: no command is guessed
        (["openssl 3.2.2-6.el9", "requests 2.32.0"], ""),
        (["x;rm 1.0.el9"], ""),
        ([], ""),
    ],
)
def test_a_command_only_when_the_packages_say_which(fixes, said):
    assert command(fixes) == said


def test_the_two_blocks():
    page = in_short({"cve_id": CVE, "description": KERNEL, "fixes": ["kernel-core 5.14.0-611.el9"],
                     "kev_date_added": "2099-01-02", "due_date": "2099-01-05",
                     "remedy": {"summary": "A <b>local</b> user gets root.", "workaround": "Disable it.",
                                "links": [{"kind": "patch", "url": "javascript:alert(1)"}]}})  # fmt: skip
    assert "A &lt;b&gt;local&lt;/b&gt; user" in page and "javascript" not in page
    assert "restart the machine" in page and "Disable it." in page and "due 2099-01-05" in page
    assert page.index("What it is") < page.index("What to do")
    bare = in_short({"cve_id": CVE, "description": "", "fixes": []})
    assert "No source describes it yet" in bare and "No source read names a fix" in bare
    listed = in_short({"cve_id": CVE, "remedy": {"fixed_in": ["RT-100: 1.4"]}})
    assert "RT-100: 1.4" in listed and "from the CVE record" in listed


def test_the_software_concerned_on_the_machine():
    page = in_short({"cve_id": CVE, "match": {"product": "kernel-core"}, "affected_versions": ["5.14.0-687.el9"],
                     "seen_by": {"trivy": "2099-01-02T01:00:00+00:00"}})  # fmt: skip
    assert "<b>kernel-core</b>, installed 5.14.0-687.el9" in page and "seen by trivy on 2099-01-02" in page
