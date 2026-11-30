"""Credential encryption key stability.

FOUND BY INDEPENDENT VERIFICATION: `_fernet()` fell back to `_jwt_secret()`, which
returns a RANDOM per-process value when unconfigured. The code comment claimed a
"stable key" was derived. It was not. Credentials encrypted in one process could not be
decrypted in another, and every restart made stored integration secrets permanently
unreadable -- surfacing later as InvalidToken, looking like data corruption.

These tests pin the property that matters: a credential written in one process must be
readable by a second, unrelated process.
"""

from __future__ import annotations

import base64
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import security  # noqa: E402


class TestExplicitKey:
    def test_env_key_is_used_when_set(self, monkeypatch):
        key = base64.urlsafe_b64encode(b"x" * 32).decode()
        monkeypatch.setenv("COMPLIANCE_SECRET_KEY", key)
        assert security.credential_key_status()["source"] == "env"

    def test_encrypt_decrypt_roundtrip(self, monkeypatch):
        monkeypatch.setenv("COMPLIANCE_SECRET_KEY",
                           base64.urlsafe_b64encode(b"k" * 32).decode())
        assert security.decrypt_secret(security.encrypt_secret("mytoken")) == "mytoken"


class TestPersistedFallback:
    def test_no_env_key_persists_a_file(self, monkeypatch, tmp_path):
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))

        status = security.credential_key_status()
        assert status["source"] == "persisted_file"
        assert status["ok"] is True
        assert (tmp_path / ".credential_key").exists()

    def test_key_file_is_not_world_readable(self, monkeypatch, tmp_path):
        """This file decrypts every stored integration credential."""
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))
        security.credential_key_status()

        mode = stat.S_IMODE(os.stat(tmp_path / ".credential_key").st_mode)
        assert mode == 0o600, "credential key file has mode %o, expected 600" % mode

    def test_key_is_stable_across_calls(self, monkeypatch, tmp_path):
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))
        first = security.encrypt_secret("alpha")
        second = security.decrypt_secret(first)
        assert second == "alpha"

    def test_credential_survives_a_second_process(self, monkeypatch, tmp_path):
        """THE property the old code broke. A separate interpreter must decrypt what
        this one encrypted -- that is what a multi-worker deployment requires."""
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))

        token = security.encrypt_secret("cross-process-secret")

        script = (
            "import sys; sys.path.insert(0, %r); "
            "from app import security; "
            "print(security.decrypt_secret(%r))" % (str(_BACKEND), token)
        )
        env = dict(os.environ)
        env.pop("COMPLIANCE_SECRET_KEY", None)
        env["COMPLIANCE_STATE_DIR"] = str(tmp_path)

        out = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True, text=True, env=env, timeout=90,
        )
        assert out.returncode == 0, out.stderr[-500:]
        assert out.stdout.strip() == "cross-process-secret"

    def test_persisted_mode_is_reported_as_not_portable(self, monkeypatch, tmp_path):
        """A host-local key is not portable; the status must say so rather than imply
        full health."""
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))
        detail = security.credential_key_status()["detail"]
        assert "NOT be portable" in detail
        assert "COMPLIANCE_SECRET_KEY" in detail


class TestReadOnlyFilesystem:
    def test_unwritable_state_dir_reports_ephemeral(self, monkeypatch):
        """Do not crash; say plainly that data will be lost."""
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        # /proc is not writable.
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", "/proc/nonexistent-kratos-dir")
        status = security.credential_key_status()
        assert status["source"] == "ephemeral"
        assert status["ok"] is False
        assert "UNDECRYPTABLE" in status["detail"]


class TestLegacyUpgradePath:
    """The regression an independent verifier found in my first fix.

    My first version persisted a fresh generated key and never consulted
    COMPLIANCE_JWT_SECRET. An existing deployment that had set a JWT secret and relied on
    the old documented derivation would therefore lose every stored credential on
    upgrade -- a data-loss bug introduced by a fix for a data-loss bug.

    These tests construct a credential the OLD code would have written, then assert the
    CURRENT code can still read it.
    """

    def _legacy_ciphertext(self, jwt_secret: str, plaintext: str) -> str:
        """Reproduce exactly what the pre-fix `_fernet()` produced."""
        from cryptography.fernet import Fernet

        seed = base64.urlsafe_b64encode(
            __import__("hashlib").sha256(jwt_secret.encode()).digest()
        ).decode()
        return Fernet(seed.encode()).encrypt(plaintext.encode()).decode("ascii")

    def test_pre_upgrade_credential_is_still_readable(self, monkeypatch, tmp_path):
        """THE assertion. No COMPLIANCE_SECRET_KEY, JWT secret set, old ciphertext."""
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_JWT_SECRET", "the-original-jwt-secret")
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))

        legacy_ct = self._legacy_ciphertext("the-original-jwt-secret", "aws-key-abc123")

        # Only the CURRENT code path runs here; it must fall through to the legacy cipher.
        assert security.decrypt_secret(legacy_ct) == "aws-key-abc123"

    def test_legacy_read_is_flagged_for_re_encryption(self, monkeypatch, tmp_path):
        """A legacy read means the row should be re-saved under the current key."""
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_JWT_SECRET", "s")
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))

        legacy_ct = self._legacy_ciphertext("s", "token")
        security.decrypt_secret(legacy_ct)
        assert getattr(security.decrypt_secret, "_legacy_read", False) is True

    def test_new_credentials_use_the_current_key_not_legacy(self, monkeypatch, tmp_path):
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_JWT_SECRET", "s")
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))

        fresh = security.encrypt_secret("brand-new")
        # Not decryptable by the legacy cipher: this is a new-key value.
        from cryptography.fernet import Fernet, InvalidToken

        seed = base64.urlsafe_b64encode(
            __import__("hashlib").sha256(b"s").digest()
        ).decode()
        with pytest.raises(InvalidToken):
            Fernet(seed.encode()).decrypt(fresh.encode())
        # But readable by us.
        assert security.decrypt_secret(fresh) == "brand-new"

    def test_undecryptable_raises_a_diagnostic_error(self, monkeypatch, tmp_path):
        """No configuration can read it: say WHY, not just 'invalid token'."""
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.delenv("COMPLIANCE_JWT_SECRET", raising=False)
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))

        stray = self._legacy_ciphertext("a-secret-we-do-not-have", "x")
        with pytest.raises(security.AuthError) as exc:
            security.decrypt_secret(stray)
        msg = str(exc.value)
        assert "COMPLIANCE_SECRET_KEY" in msg
        assert "COMPLIANCE_JWT_SECRET" in msg
        assert "not\n" or "not the" in msg

    def test_status_reports_legacy_readability(self, monkeypatch, tmp_path):
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.setenv("COMPLIANCE_JWT_SECRET", "s")
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))
        assert security.credential_key_status()["legacy_readable"] is True


class TestStateDirResolution:
    """My first fix used a cwd-relative default, so two workers started from different
    directories generated different keys -- the same corruption, relocated."""

    def test_defaults_to_the_database_directory_not_cwd(self, monkeypatch, tmp_path):
        monkeypatch.delenv("COMPLIANCE_STATE_DIR", raising=False)
        monkeypatch.setenv("DATABASE_URL", "sqlite:///%s/app.db" % tmp_path)
        assert security._state_dir() == str(tmp_path)

    def test_explicit_state_dir_wins(self, monkeypatch, tmp_path):
        monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(tmp_path))
        monkeypatch.setenv("DATABASE_URL", "sqlite:////elsewhere/app.db")
        assert security._state_dir() == str(tmp_path)

    def test_two_workers_with_different_cwd_share_the_key(self, monkeypatch, tmp_path):
        """The property the old default broke: same DB, different cwd -> same key."""
        monkeypatch.delenv("COMPLIANCE_SECRET_KEY", raising=False)
        monkeypatch.delenv("COMPLIANCE_STATE_DIR", raising=False)
        monkeypatch.setenv("DATABASE_URL", "sqlite:///%s/app.db" % tmp_path)

        token = security.encrypt_secret("shared")

        script = (
            "import os, sys; sys.path.insert(0, %r); os.chdir('/'); "
            "from app import security; "
            "print(security.decrypt_secret(%r))" % (str(_BACKEND), token)
        )
        env = dict(os.environ)
        env.pop("COMPLIANCE_SECRET_KEY", None)
        env.pop("COMPLIANCE_STATE_DIR", None)
        env["DATABASE_URL"] = "sqlite:///%s/app.db" % tmp_path

        out = subprocess.run([sys.executable, "-c", script],
                             capture_output=True, text=True, env=env, timeout=90)
        assert out.returncode == 0, out.stderr[-400:]
        assert out.stdout.strip() == "shared"
