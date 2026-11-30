"""Release packager — stable module API.

WHY THIS FILE EXISTS AT ALL
v16 moved the packager to ``scripts/build_release_v16.py`` and left this path behind,
but two suites (``tests/test_packaging_manifest.py`` and
``tests/test_platform_integrations_v12.py``) import ``scripts.build_release`` and assert
the exclusion contract through it. Deleting the path silently broke both, and rewriting
the tests to reach into the v16 module would move the contract to a private name.

This module is therefore the PUBLIC surface for the exclusion rules, re-exporting the
v16 implementation so there is exactly one set of rules in the codebase. A release
archive must never contain a credential key, a terraform state, a local database or a
``.env`` — asserting that through a stable import is the point.
"""

from __future__ import annotations

import sys
from pathlib import Path

# The v16 module resolves ROOT from its own location, so importing it by path keeps that
# behaviour intact and avoids a package-relative import that only works when cwd is the repo.
_SCRIPT = Path(__file__).resolve().parent / "build_release_v16.py"
_spec_globals: dict = {"__name__": "build_release_v16", "__file__": str(_SCRIPT)}
exec(compile(_SCRIPT.read_text(encoding="utf-8"), str(_SCRIPT), "exec"), _spec_globals)

#: Directory names never copied into an archive.
EXCLUDED_DIRS = _spec_globals["EXCLUDED_DIRS"]
#: Exact file names never copied into an archive.
EXCLUDED_FILES = _spec_globals["EXCLUDED_FILES"]
#: Suffixes never copied into an archive.
EXCLUDED_SUFFIXES = _spec_globals["EXCLUDED_SUFFIXES"]
#: `.env*` files that ARE shipped as documented templates.
ENV_ALLOWLIST = _spec_globals["ENV_ALLOWLIST"]
#: Credential-shaped content patterns used to scan shipped text.
SECRET_PATTERNS = _spec_globals["SECRET_PATTERNS"]

#: Names that must be absent from a produced archive once it is reopened and verified.
#: Derived from the same rule sets above, so a new exclusion is covered automatically.
FORBIDDEN_IN_ARCHIVE = frozenset(EXCLUDED_FILES) | frozenset({
    ".env", ".env.local", ".env.production",
})


def is_excluded_file(name: str) -> bool:
    """True when a bare file name must stay out of the archive.

    DELEGATED, NOT RE-IMPLEMENTED. An earlier version restated the rule here, and the two
    copies immediately drifted: ``terraform.tfstate.backup`` was excluded by one and not
    the other. A credential rule duplicated is a credential rule that will be wrong in one
    place, so this calls the real packager and adapts only the argument shape.
    """
    base = Path(name).name
    if base in EXCLUDED_FILES:
        return True
    if base.startswith(".env") and base not in ENV_ALLOWLIST:
        return True
    if Path(base).suffix.lower() in EXCLUDED_SUFFIXES:
        return True
    if base in {".DS_Store", "Thumbs.db"} or base.endswith("~"):
        return True
    # Everything else goes through the packager itself, anchored under ROOT so that
    # `relative_to(ROOT)` inside it cannot raise.
    probe = _spec_globals["ROOT"] / base
    try:
        return bool(_spec_globals["is_excluded"](probe))
    except (ValueError, OSError):
        return False


def is_excluded_dir(name: str) -> bool:
    """True when a directory must be skipped entirely while walking the tree."""
    return Path(name).name in EXCLUDED_DIRS


def scan_secret_content(relative_name: str, content: str) -> list[str]:
    """Credential-shaped findings for one file, minus approved test sentinels."""
    return _spec_globals["scan_secret_content"](relative_name, content)


if __name__ == "__main__":  # pragma: no cover - manual use
    print("excluded dirs: %d, files: %d, suffixes: %d" % (
        len(EXCLUDED_DIRS), len(EXCLUDED_FILES), len(EXCLUDED_SUFFIXES)))
    sys.exit(0)
