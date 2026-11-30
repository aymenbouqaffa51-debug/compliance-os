"""Repository-root pytest configuration.

WHY THIS FILE EXISTS
--------------------
`backend/tests_api/conftest.py` puts `backend/` on `sys.path` so `import app...` resolves.
That works when the API suite runs alone. It does NOT help `tests/` when someone runs the
documented combined command:

    pytest tests/ backend/tests_api/

Collection order matters. `tests/` is collected first, and a module there that needs the
ORM (`tests/test_seed_demo.py` verifies the seeded audit chain) fails at import with
`ModuleNotFoundError: No module named 'app'` -- even though the same import works fine a
moment later when the API conftest loads.

The suite passing "alone" and failing "together" is the signature of a harness defect
rather than a product one, and it was reporting product failures that did not exist.
Putting the path here makes the import independent of collection order.

This file does NOT create a database, bind an engine, or set COMPLIANCE_DB. Schema and
database isolation stay in `backend/tests_api/conftest.py`, which rebinds a fresh database
per test module. Adding a second place that decides which database to use would
reintroduce exactly the class of bug this comment is about.
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_BACKEND = _ROOT / "backend"

# `import app...` must work no matter which directory pytest was invoked from.
for _p in (str(_ROOT), str(_BACKEND)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
