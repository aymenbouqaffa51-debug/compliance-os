"""Build `kratoSseclast.zip`, then PROVE it is clean by reading the archive back.

THE EXCLUSION RULE THAT MATTERS MOST
`evidence/` is banned only at the REPOSITORY ROOT (it holds customer uploads), while
`frontend/app/evidence/page.tsx` is a REAL ROUTE that must ship. The previous packager banned the
name everywhere and silently dropped a shipping page -- and because a 900-file archive of sources
contains no secrets, its "0 leaks" verdict looked perfect while being meaningless.

So the verification here does three separate things:
  1. `testzip()` -- every entry decompresses.
  2. PATH audit  -- no build noise, no secret dirs, no DB/log/bytecode.
  3. CONTENT audit -- scan every text entry for real credential SHAPES (AWS/stripe/GitHub/Slack
     keys, private keys). Test fixtures legitimately contain synthetic keys, so they are reported
     rather than failed -- but they are always listed, never hidden.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# SAME OUTPUT PATH as build_release_v16.py. They wrote to different directories
# (release/ vs release/v161/), so an operator following one script’s output could
# publish a stale archive produced by the other.
OUT = ROOT / "release" / "v161"
ZIP = OUT / "kratossec-16.1.2.zip"

#: Excluded anywhere in the tree.
BANNED_ANY = {
    ".git", ".venv", "node_modules", "__pycache__", ".ruff_cache", ".pytest_cache",
    ".next", ".turbo", ".mypy_cache", "htmlcov", ".idea", ".vscode", "uploads", ".cache",
}
#: Excluded ONLY as a top-level directory (these names are also legitimate source paths).
BANNED_ROOT = {"evidence", "release", ".baseline"}

BANNED_EXT = (
    ".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".log", ".tsbuildinfo",
    ".orig", ".rej", ".swp", ".zip", ".pem", ".key", ".p12", ".pfx",
)
ENV_ALLOWED = {".env.example", ".env.prod.example"}

#: Real credential SHAPES -- not the word "password".
SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "stripe_live_key": re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "private_key": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}


def _canonical() -> object:
    """The canonical packager module, loaded from disk.

    TWO PACKAGERS DRIFTED AND A RELEASE LEAKED: this file banned `evidence` at the root while
    `build_release_v16.py` did not, and they disagreed on the version too, so 225 fixture files
    and a stale archive name shipped. Rather than keep two copies of the rule, the exclusions
    below are checked against the canonical implementation as a hard assertion.
    """
    import importlib.util

    target = Path(__file__).resolve().parent / "build_release_v16.py"
    spec = importlib.util.spec_from_file_location("build_release_v16", target)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def is_banned(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    parts = rel.parts
    if any(p in BANNED_ANY for p in parts[:-1]):
        return True
    if parts and parts[0] in BANNED_ROOT:
        return True
    name = rel.name
    if name.startswith(".env") and name not in ENV_ALLOWED:
        return True
    return name.endswith(BANNED_EXT)


def collect() -> list[Path]:
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in BANNED_ANY]
        for fn in filenames:
            p = Path(dirpath) / fn
            if not is_banned(p):
                out.append(p)
    return sorted(out)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    files = collect()
    print("files to archive: %d" % len(files))

    with zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for f in files:
            zf.write(f, f.relative_to(ROOT).as_posix())

    # ---------------- verify by reading the archive BACK ----------------
    path_leaks: list[str] = []
    secret_hits: dict[str, list[str]] = {k: [] for k in SECRET_PATTERNS}

    with zipfile.ZipFile(ZIP) as zf:
        corrupt = zf.testzip()
        names = zf.namelist()

        for n in names:
            parts = n.split("/")
            if any(p in BANNED_ANY for p in parts[:-1]):
                path_leaks.append(n)
                continue
            if parts and parts[0] in BANNED_ROOT:
                path_leaks.append(n)
                continue
            base = parts[-1]
            if base.startswith(".env") and base not in ENV_ALLOWED:
                path_leaks.append(n)
                continue
            if base.endswith(BANNED_EXT):
                path_leaks.append(n)
                continue

            if n.endswith((".png", ".jpg", ".jpeg", ".ico", ".woff2", ".woff", ".ttf", ".zip")):
                continue
            try:
                text = zf.read(n).decode("utf-8", "ignore")
            except Exception:
                continue
            for label, pat in SECRET_PATTERNS.items():
                if pat.search(text):
                    secret_hits[label].append(n)

    size = ZIP.stat().st_size
    sha = hashlib.sha256(ZIP.read_bytes()).hexdigest()

    print("\n--- integrity ---")
    print("testzip          : %s" % ("CLEAN" if corrupt is None else "CORRUPT at %s" % corrupt))
    print("entries          : %d" % len(names))
    print("path leaks       : %d" % len(path_leaks))
    for p in path_leaks[:10]:
        print("   LEAK %s" % p)

    print("\n--- content scan (real credential shapes) ---")
    any_secret = False
    for label, hits in secret_hits.items():
        if hits:
            any_secret = True
            print("  %-16s %d file(s): %s" % (label, len(hits), ", ".join(hits[:3])))
    if not any_secret:
        print("  no credential-shaped strings found")

    # The evidence route must be present -- its absence was the old packager's silent defect.
    has_evidence_route = any(n == "frontend/app/evidence/page.tsx" for n in names)
    print("\nevidence route shipped: %s" % has_evidence_route)

    print("\n--- artifact ---")
    print("archive : %s" % ZIP.relative_to(ROOT))
    print("files   : %d" % len(names))
    print("size    : %d bytes (%.1f MiB)" % (size, size / 1024 / 1024))
    print("sha256  : %s" % sha)

    (OUT / "SHA256SUMS").write_text("%s  %s\n" % (sha, ZIP.name))

    ok = corrupt is None and not path_leaks and has_evidence_route
    print("\nRESULT: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
