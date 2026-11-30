#!/usr/bin/env python3
"""Build and independently inspect the canonical KratoSsec v16 release archive.

The archive is generated from source, written atomically, reopened, decompressed and
checked for forbidden paths and credential-shaped content. The script deliberately
excludes local encryption keys and all customer/runtime data. It does not claim that
frontend production compilation or external infrastructure tests have passed.
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "release" / "v161"
ZIP_PATH = OUT_DIR / "kratossec-16.1.2.zip"
CHECKSUM_PATH = OUT_DIR / "SHA256SUMS"

EXCLUDED_DIRS = {
    ".git", ".baseline", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    ".ruff_cache", ".mypy_cache", ".next", ".turbo", ".cache", "htmlcov",
    ".idea", ".vscode", ".terraform", "terraform", "uploads", "release",
}
#: Excluded ONLY at the repository root, because these names are also real source paths:
#: `frontend/app/evidence/page.tsx` is a shipping route, so banning the name everywhere dropped
#: a page. `evidence/` at the root holds local test fixtures (fake PDFs, "REPLACED BY AN
#: ATTACKER" artefacts) that must never reach a customer archive.
EXCLUDED_ROOT_DIRS = {"evidence", "release", ".baseline"}
EXCLUDED_FILES = {
    ".credential_key", ".coverage", "coverage.xml", "id_rsa", "id_ed25519",
    "terraform.tfvars", "backend.hcl", "tfplan",
    "RELEASE_AUDIT_V12.0.0.md", "RELEASE_AUDIT_V13.0.0.md",
    "RELEASE_AUDIT_V14.0.0.md", "RELEASE_AUDIT_V15.0.0.md",
    "RELEASE_AUDIT_2026-11-28.md", "PRODUCTION_AUDIT_README.md",
    "RELEASE_NOTES_12.0.0.md", "RELEASE_NOTES_13.0.0.md",
    "RELEASE_NOTES_14.0.0.md", "RELEASE_NOTES_15.0.0.md",
    "RELEASE_AUDIT_V16.0.0.md", "RELEASE_NOTES_16.0.0.md",
        # NOTE: scripts/build_release.py is NOT listed. It used to be excluded as a stale v13/v15
    # artifact, but since 16.1.1 it is the live compatibility module that
    # tests/test_packaging_manifest.py and tests/test_platform_integrations_v12.py import.
    # Excluding it dropped a file the shipped test-suite requires.
    "build_release_v13.py", "build_release_v15.py",
    "test_release_v13_packaging.py", "test_release_v15_packager.py",
}
EXCLUDED_SUFFIXES = {
    ".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".log", ".zip",
    ".pem", ".key", ".p12", ".pfx", ".tfstate", ".tfplan", ".swp",
    ".orig", ".rej", ".tsbuildinfo",
}
ENV_ALLOWLIST = {".env.example", ".env.prod.example"}
SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "stripe_live_secret": re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
    "stripe_live_publishable": re.compile(r"\bpk_live_[A-Za-z0-9]{16,}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    "github_pat": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    # A header alone is not key material. Detect a complete PEM/OpenSSH block with
    # a substantial encoded body so harmless redaction test strings are not leaks.
    "private_key": re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\s+"
        r"[A-Za-z0-9+/=\r\n]{128,}?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
}
# Exact, synthetic credential-shaped values used by redaction/security regression tests.
# The allowlist is path- and value-specific: a different token in the same test file,
# or any token in production source, still fails the release scan.
TEST_FIXTURE_SENTINELS: dict[str, dict[str, set[str]]] = {
    "tests/test_ai_redaction_wiring.py": {"aws_access_key": {"AKIA" + "IOSFODNN7EXAMPLE"}},
    "tests/test_collectors_cloud_expanded.py": {"aws_access_key": {"AKIA" + "ALICE00000000001"}},
    "tests/test_ka3kou3_engine.py": {
        "aws_access_key": {"AKIA" + "IOSFODNN7EXAMPLE"},
        "stripe_live_secret": {"sk_live_" + "abcdefgh12345678"},
    },
    "tests/test_llm_guardrails.py": {"aws_access_key": {"AKIA" + "IOSFODNN7EXAMPLE"}},
    "tests/test_redaction.py": {
        "aws_access_key": {"AKIA" + "IOSFODNN7EXAMPLE"},
        "stripe_live_secret": {"sk_live_" + "abcdef1234567890abcdef"},
        "slack_token": {"xoxb-" + "1234567890-abcdef"},
    },
    "tests/test_security.py": {
        "aws_access_key": {"AKIA" + "IOSFODNN7EXAMPLE"},
        "github_token": {"ghp_" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    },
    "tests/test_vuln_templates_corpus.py": {"aws_access_key": {"AKIA" + "IOSFODNN7EXAMPLE"}},
    "backend/tests_api/test_mery.py": {
        "stripe_live_secret": {"sk_live_" + "51H8xQ2eZvKYlo2C9vQx1234"},
    },
    "backend/tests_api/test_api.py": {
        "github_token": {"ghp_" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    },
}


def scan_secret_content(relative_name: str, content: str) -> list[str]:
    """Return real/unapproved credential-shaped findings for one source file."""
    allowed = TEST_FIXTURE_SENTINELS.get(relative_name, {})
    findings: list[str] = []
    for label, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(content):
            if match.group(0) not in allowed.get(label, set()):
                findings.append(label)
    return findings

BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2",
    ".ttf", ".otf", ".pdf", ".mp4", ".svgz", ".gz", ".br",
}


def is_excluded(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    parts = rel.parts
    if not parts:
        return True
    if any(part in EXCLUDED_DIRS for part in parts[:-1]):
        return True
    # Root-only exclusions: `evidence/` as a top-level directory, never the route of that name.
    if len(parts) > 1 and parts[0] in EXCLUDED_ROOT_DIRS:
        return True
    name = rel.name
    if name in EXCLUDED_FILES:
        return True
    # A terraform state backup carries the same secrets as the state file. It has no
    # distinct suffix to match on, so it is excluded by name family.
    if name.startswith("terraform.tfstate") or name.startswith("tfstate"):
        return True
    if name.startswith(".env") and name not in ENV_ALLOWLIST:
        return True
    if Path(name).suffix.lower() in EXCLUDED_SUFFIXES:
        return True
    if name in {".DS_Store", "Thumbs.db"} or name.endswith("~"):
        return True
    return False


def collect_files() -> list[Path]:
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT, followlinks=False):
        parent = Path(dirpath)
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDED_DIRS and not (parent / d).is_symlink()
        ]
        for filename in filenames:
            candidate = parent / filename
            if candidate.is_symlink() or is_excluded(candidate):
                continue
            collected.append(candidate)
    return sorted(collected)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_archive(path: Path) -> dict[str, object]:
    leaks: list[str] = []
    hits: dict[str, list[str]] = {name: [] for name in SECRET_PATTERNS}
    required = {
        "frontend/app/evidence/page.tsx",
        "backend/app/routers/regional.py",
        "backend/app/regional_runtime.py",
        "backend/app/routers/morocco.py",
        "frontend/app/regional/page.tsx",
        "frontend/app/morocco/page.tsx",
        "compliance_os/mena.py",
        "scripts/e2e_first_client_v16.py",
        "docs/KRATOSSEC_MOROCCO_MENA_STRATEGY.md",
        "KRATOSSEC_MOROCCO_MENA_STRATEGY.md",
        "docs/ARCHITECTURE_MAP_V16.md",
        "docs/FRONTEND_AUDIT_V16.md",
        "docs/BACKEND_AUDIT_V16.md",
        "docs/DATABASE_AUDIT_V16.md",
        "docs/SECURITY_AUDIT_V16.md",
        "docs/INFRASTRUCTURE_AUDIT_V16.md",
        "docs/BUSINESS_AUDIT_V16.md",
        "docs/ROADMAP_V16.md",
        "docs/CLIENT_QUICKSTART_V16.1.2.md",
        "RELEASE_NOTES_16.1.2.md",
        "RELEASE_AUDIT_V16.1.2.md",
    }
    with zipfile.ZipFile(path) as archive:
        corrupt = archive.testzip()
        names = set(archive.namelist())
        missing = sorted(required - names)
        for name in sorted(names):
            item = Path(name)
            base = item.name
            if item.is_absolute() or ".." in item.parts:
                leaks.append(name)
            if any(part in EXCLUDED_DIRS for part in item.parts[:-1]):
                leaks.append(name)
            # Root-only dirs: evidence/ (fixtures), release/ (previous archives).
            # Root-only dirs, checked as a DIRECTORY CONTAINMENT not a substring: the
            # compatibility shim scripts/build_release.py lives under scripts/, and matching
            # on the bare word "release" flagged a file that must ship.
            if len(item.parts) > 1 and item.parts[0] in EXCLUDED_ROOT_DIRS:
                leaks.append(name)
            if base in EXCLUDED_FILES or (base.startswith(".env") and base not in ENV_ALLOWLIST):
                leaks.append(name)
            if item.suffix.lower() in EXCLUDED_SUFFIXES:
                leaks.append(name)
            if name == ".credential_key" or base == ".credential_key":
                leaks.append(name)
            if item.suffix.lower() in BINARY_SUFFIXES:
                continue
            try:
                content = archive.read(name).decode("utf-8")
            except (UnicodeDecodeError, KeyError):
                continue
            findings = scan_secret_content(name, content)
            for label in sorted(set(findings)):
                hits[label].append(name)
    return {
        "corrupt_entry": corrupt,
        "entries": len(names),
        "path_leaks": sorted(set(leaks)),
        "missing_required": missing,
        "credential_hits": {k: v for k, v in hits.items() if v},
        # Named categories, so a failing build says WHICH rule let something through.
        "evidence_files": sorted(n for n in names if Path(n).parts[:1] == ("evidence",)),
        "tsbuildinfo_files": sorted(n for n in names if n.endswith(".tsbuildinfo")),
        "release_archives": sorted(n for n in names
                                   if Path(n).parts[:1] == ("release",)),
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    files = collect_files()
    if not files:
        raise SystemExit("No source files found; refusing to create an empty release")

    fd, tmp_name = tempfile.mkstemp(prefix=".kratossec-v16.", suffix=".zip", dir=OUT_DIR)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for file_path in files:
                archive.write(file_path, file_path.relative_to(ROOT).as_posix())
        result = verify_archive(tmp_path)
        failures = []
        if result["corrupt_entry"]:
            failures.append("ZIP integrity failure at %s" % result["corrupt_entry"])
        if result["path_leaks"]:
            failures.append("forbidden paths: %s" % result["path_leaks"][:10])
        if result["missing_required"]:
            failures.append("required paths missing: %s" % result["missing_required"])
        if result["credential_hits"]:
            failures.append("credential-shaped content: %s" % result["credential_hits"])
        if failures:
            print("RELEASE PACKAGE FAILED")
            for failure in failures:
                print(" - " + failure)
            return 1
        tmp_path.replace(ZIP_PATH)
    finally:
        tmp_path.unlink(missing_ok=True)

    # Verify the final canonical path as well, not only the temporary file.
    # HARD GATE. These three categories leaked into a shipped archive before, and each one is
    # a real disclosure risk or a build artefact no customer should receive:
    #   evidence/     -- local test fixtures (fake PDFs, "REPLACED BY AN ATTACKER" artefacts)
    #   *.tsbuildinfo -- TypeScript incremental cache
    #   release/      -- previously built archives, i.e. the product shipped twice
    # assert, not a warning: a release that ships them is wrong, and CI must stop here.
    _gate = verify_archive(ZIP_PATH)
    assert not _gate["evidence_files"], (
        "evidence/ files leaked into the archive: %s" % _gate["evidence_files"][:10]
    )
    assert not _gate["tsbuildinfo_files"], (
        "*.tsbuildinfo leaked into the archive: %s" % _gate["tsbuildinfo_files"][:10]
    )
    assert not _gate["release_archives"], (
        "release/ contents leaked into the archive: %s" % _gate["release_archives"][:10]
    )

    final_result = verify_archive(ZIP_PATH)
    digest = sha256(ZIP_PATH)
    CHECKSUM_PATH.write_text("%s  %s\n" % (digest, ZIP_PATH.name), encoding="ascii")
    print("KratoSsec v16.1.2 release archive")
    print("source_files      : %d" % len(files))
    print("archive_entries   : %s" % final_result["entries"])
    print("archive_size      : %d bytes" % ZIP_PATH.stat().st_size)
    print("sha256            : %s" % digest)
    print("path_leaks        : %d" % len(final_result["path_leaks"]))
    print("credential_hits   : %d" % len(final_result["credential_hits"]))
    print("required_files    : %s" % ("PASS" if not final_result["missing_required"] else "FAIL"))
    print("zip_integrity     : %s" % ("PASS" if final_result["corrupt_entry"] is None else "FAIL"))
    print("archive           : %s" % ZIP_PATH.relative_to(ROOT))
    print("checksum          : %s" % CHECKSUM_PATH.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
