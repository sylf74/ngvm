# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""`via`: pillar 1 commands.

  via collect …         build a records file for a set of CVEs (intel)
  via intel-serve …     the shared intelligence service of every tenant and the radar's feed (intel, D17)
  via watch …           draft alerts for what is new since the last run (alert)
  via send …            mail the alerts of a watch run to the client (alert)
  via check-sources …   read every watch source once and report (alert)
  via contacts …        check contacts.yaml and list who receives what (alert)
  via test-mail …       send one test message with this project's mail settings (alert)
  via check-template …  check the Word template of the alert sheet (alert)
  via serve …           the watch service of one tenant, on Kubernetes (service)
  via service …         the watch, the send and the inventory push of a tenant on Kubernetes (service)

`via <command> -h` gives the options of each command.
"""

from __future__ import annotations

import sys

INTEL = {"collect", "intel-serve"}
ALERT = {"watch", "send", "check-sources", "contacts", "test-mail", "check-template"}
SERVICE = {"serve", "service"}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] in (["--version"], ["-V"]):  # v0.34.1
        from ngvm import __version__

        print(f"via {__version__}")
        return 0
    if args and args[0] in INTEL:
        from .intel.cli import main as intel_main

        return intel_main(args)
    if args and args[0] in ALERT:
        from .alert.cli import main as alert_main

        return alert_main(args)
    if args and args[0] in SERVICE:
        from .service.cli import main as service_main

        return service_main(args)
    print(__doc__.strip())
    return 0 if args[:1] in (["-h"], ["--help"]) else 2


if __name__ == "__main__":
    sys.exit(main())
