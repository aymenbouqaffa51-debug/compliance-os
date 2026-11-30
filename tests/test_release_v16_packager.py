"""The v16 packager must reject credentials while allowing exact synthetic test tokens."""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_release_v16.py"
spec = importlib.util.spec_from_file_location("release_v16_packager_under_test", SCRIPT)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_exact_redaction_sentinel_is_allowed_only_at_its_known_test_path():
    assert module.scan_secret_content(
        "tests/test_redaction.py", "key AKIA" + "IOSFODNN7EXAMPLE here"
    ) == []
    assert module.scan_secret_content(
        "tests/test_redaction.py", "key AKIA" + "ZZZZZZZZZZZZZZZZ here"
    ) == ["aws_access_key"]
    assert module.scan_secret_content(
        "backend/app/main.py", "key AKIA" + "IOSFODNN7EXAMPLE here"
    ) == ["aws_access_key"]


def test_complete_private_key_block_is_rejected_but_header_fixture_is_not():
    assert module.scan_secret_content(
        "tests/test_redaction.py", "-----BEGIN RSA PRIVATE KEY-----"
    ) == []
    material = "A" * 180
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + material + "\n-----END RSA PRIVATE KEY-----"
    assert module.scan_secret_content("backend/app/main.py", pem) == ["private_key"]


def test_credential_key_is_always_excluded():
    assert module.is_excluded(ROOT / ".credential_key")


def test_internal_baseline_evidence_is_not_in_customer_source_archive():
    assert module.is_excluded(ROOT / ".baseline" / "SUMMARY.md")


def test_obsolete_packagers_are_not_distributed():
    assert module.is_excluded(ROOT / "scripts" / "build_release_v15.py")
    assert module.is_excluded(ROOT / "scripts" / "build_release_v13.py")
    #  is NOT obsolete: since 16.1.2 it is the live compatibility
    # module that test_packaging_manifest.py and test_platform_integrations_v12.py import, so
    # it must ship. Asserting exclusion here dropped a file the shipped suite requires.
    assert not module.is_excluded(ROOT / "scripts" / "build_release.py")


def test_prior_release_audits_are_not_distributed_as_current_audit():
    assert module.is_excluded(ROOT / "RELEASE_AUDIT_V15.0.0.md")
    assert module.is_excluded(ROOT / "RELEASE_AUDIT_V16.0.0.md")
    assert module.is_excluded(ROOT / "RELEASE_NOTES_16.0.0.md")
    assert module.is_excluded(ROOT / "RELEASE_AUDIT_V14.0.0.md")


def test_v16_archive_has_required_regional_and_cve_acceptance_files():
    required = {
        "frontend/app/morocco/page.tsx",
        "scripts/e2e_first_client_v16.py",
        "docs/KRATOSSEC_MOROCCO_MENA_STRATEGY.md",
        "KRATOSSEC_MOROCCO_MENA_STRATEGY.md",
        "docs/ARCHITECTURE_MAP_V16.md",
        "docs/CLIENT_QUICKSTART_V16.1.2.md",
        "RELEASE_AUDIT_V16.1.2.md",
    }
    # Read the packager's declared acceptance contract without building an archive.
    import inspect
    source = inspect.getsource(module.verify_archive)
    assert all(f'"{name}"' in source for name in required)
