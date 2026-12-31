# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The kernel a host runs, against the kernels it has installed (v0.41.0).

A distribution keeps the previous kernels beside the new one, to boot them if needed. Trivy reads the list of
packages: an updated and restarted host kept every flaw of the kernel it no longer runs. `dnf updateinfo` errs the
other way: it compares the newest kernel installed, so a host updated but not restarted looked fixed.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

from ngvm.packages import rpm_compare

# "running <release>", then "package <version of its package>" when the release is a package's, then, only if a
# newer kernel is installed, the advisories already installed for it. Read-only, without root.
KERNEL = "nice -n 19 ionice -c3 sh -c " + shlex.quote(
    'r=$(uname -r); printf "running\\t%s\\n" "$r"; '
    "if command -v rpm >/dev/null 2>&1; then "
    "for p in kernel-core kernel; do "
    'v=$(rpm -q --qf "%{VERSION}-%{RELEASE}\\n" "$p-$r" 2>/dev/null) && '
    '{ printf "package\\t%s\\n" "$v"; break; }; done; '
    'n=$(rpm -q --last kernel-core 2>/dev/null | head -1 | cut -d" " -f1); '
    'if [ -n "$n" ] && [ "$n" != "kernel-core-$r" ] && command -v dnf >/dev/null 2>&1; then '
    'dnf -q updateinfo list --installed --security --with-cve "kernel*" 2>/dev/null | sed "s/^/installed\\t/"; fi; '
    "elif command -v dpkg-query >/dev/null 2>&1; then "
    'v=$(dpkg-query -W -f="\\${Version}" "linux-image-$r" 2>/dev/null) && printf "package\\t%s\\n" "$v"; fi; true'
)
# The packages of one kernel, installed side by side; not kernel-tools nor kernel-headers, updated in place.
RPM = frozenset(
    {"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra", "kernel-devel"}
)
DEB = re.compile(r"linux-(?:image|image-unsigned|modules|modules-extra|headers)-(\d.*)")
ADVISORY = re.compile(r"(CVE-\d{4}-\d{4,})\s+\S+\s+(kernel(?:-core)?)-(\d[^-\s]*-[^-\s]+)\.[^.\s]+$")


@dataclass(frozen=True)
class Running:
    release: str  # uname -r
    version: str  # the version of its package, "" when no package has this release (a kernel built by hand)
    pending: tuple[tuple[str, str], ...] = ()  # (CVE, fixed version): installed, waiting for a restart

    def idle(self, package: str, installed: str) -> bool:
        """Whether `package` belongs to a kernel that is installed but not running. Only when the running
        one is known as a package: otherwise nothing is set aside."""
        if not self.version:
            return False
        if package in RPM:
            return bool(installed) and rpm_compare(installed, self.version) != 0
        m = DEB.fullmatch(package)
        return bool(m) and not (self.release == m[1] or self.release.startswith(m[1] + "-"))


def parse_kernel(text: str) -> Running | None:
    release = version = ""
    pending: dict[str, str] = {}
    for line in text.splitlines():
        key, _, value = line.partition("\t")
        value = value.strip()
        if key == "running":
            release = value
        elif key == "package":
            version = value
        elif key == "installed" and version and (m := ADVISORY.match(value)):
            cve, _, fixed = m.groups()
            if rpm_compare(fixed, version) > 0 and (cve not in pending or rpm_compare(fixed, pending[cve]) < 0):
                pending[cve] = fixed  # the first kernel that fixes it is newer than the one running
    return Running(release, version, tuple(sorted(pending.items()))) if release else None
