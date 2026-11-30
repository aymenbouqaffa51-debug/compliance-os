"""Entry point for `python -m compliance_os`.

TWO COMMAND FAMILIES, DELIBERATELY SEPARATED

  * ``compliance_os.cli`` is the ASSESSMENT CLI: it evaluates frameworks and writes reports from
the local file store. It runs without a database.
  * ``app.operator_cli`` is the OPERATOR CLI: it creates a superadmin and activates plans, which
require the database. Importing it unconditionally would make the assessment CLI depend on a
reachable database, which would break every offline/CI use of the package.

The dispatch is lazy for that reason: the operator command is imported only when it is the one
being invoked, so `python -m compliance_os assess ...` keeps working on a host with no DB.
"""

from __future__ import annotations

import sys

#: Commands that need the database and therefore the backend package on the path.
OPERATOR_COMMANDS = ("create-superadmin", "activate-manual")


def main() -> int:
    argv = sys.argv[1:]
    if argv and argv[0] in OPERATOR_COMMANDS:
        # The backend package lives beside compliance_os rather than inside it, so it must be
        # added to sys.path before the import. This mirrors how the API adds it.
        import os

        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        backend = os.path.join(here, "backend")
        if os.path.isdir(backend) and backend not in sys.path:
            sys.path.insert(0, backend)
        from app.operator_cli import main as operator_main

        return operator_main(argv)

    from compliance_os.cli import main as assess_main

    return assess_main()


if __name__ == "__main__":
    raise SystemExit(main())
