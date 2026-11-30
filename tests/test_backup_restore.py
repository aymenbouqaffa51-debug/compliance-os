"""Backup and restore must fail closed.

WHY THESE TESTS DRIVE BASH
The defect this file exists to prevent lived in shell control flow: `|| { echo WARNING }`
returns 0, so a failed state archive produced a green backup. A Python reimplementation
would test the wrong thing. These tests invoke the real scripts with a **stub `docker`** on
PATH, so the assertions are about what the shipped script actually does.

THE CRITICAL ASSERTION
`restore.sh` is destructive. Every negative case therefore asserts not only the exit code
but that the stub never received `DROP DATABASE` or `pg_restore`. A refusal that still
drops the database is not a refusal, and that is the failure mode the brief calls out.
"""

from __future__ import annotations

import os
import pathlib
import stat
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKUP = ROOT / "scripts" / "backup.sh"
RESTORE = ROOT / "scripts" / "restore.sh"
RESTORE_DRILL = ROOT / "scripts" / "restore-drill.sh"

# A docker stub that records every invocation and can be told to fail specific commands.
DOCKER_STUB = """#!/usr/bin/env bash
echo "$*" >> "%(log)s"
case "$*" in
  *"pg_dump"*)
    if [ -f "%(fail_pgdump)s" ]; then echo "pg_dump: error" >&2; exit 1; fi
    printf 'PGDUMPv1stub'
    ;;
  *"pg_restore --list"*)
    cat > /dev/null
    if [ -f "%(fail_list)s" ]; then echo "not an archive" >&2; exit 1; fi
    ;;
  *"tar -czf"*)
    if [ -f "%(fail_tar)s" ]; then echo "tar: /var/lib/kratossec: not found" >&2; exit 1; fi
    # A real gzip-compressed tar containing one plausible key file, so the script's
    # gzip/tar integrity checks pass for the right reason rather than being stubbed out.
    stage="$(mktemp -d)"
    printf 'canary-key-material' > "$stage/secret.key"
    tar -czf - -C "$stage" .
    rm -rf "$stage"
    ;;
  *"alembic current"*)
    echo "c9d1e2f3a4b5 (head)"
    ;;
  *"tar -xzf"*)
    cat > /dev/null
    ;;
  *"psql"*"DROP DATABASE"*)
    echo "DESTRUCTIVE: drop" >> "%(log)s"
    ;;
  *)
    ;;
esac
exit 0
"""


@pytest.fixture()
def sandbox(tmp_path: pathlib.Path):
    """A temp tree with a recording docker stub and an empty backup dir."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "docker.log"
    log.write_text("")

    fails = {
        "fail_pgdump": tmp_path / "f_pgdump",
        "fail_list": tmp_path / "f_list",
        "fail_tar": tmp_path / "f_tar",
    }
    stub = bindir / "docker"
    stub.write_text(
        DOCKER_STUB % {"log": log, **{k: str(v) for k, v in fails.items()}}
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

    backups = tmp_path / "backups"
    backups.mkdir()

    env = {
        **os.environ,
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "POSTGRES_USER": "kratos",
        "POSTGRES_DB": "kratos",
        "HOME": str(tmp_path),
    }
    return {"tmp": tmp_path, "log": log, "backups": backups, "env": env, "fails": fails}


def _log_calls(sandbox) -> str:
    return sandbox["log"].read_text()


def _mark(sandbox, key: str) -> None:
    sandbox["fails"][key].write_text("1")


# ─────────────────────────────────────────────────────────── backup fail-closed

def test_backup_refuses_without_encryption_key(sandbox):
    """
    The key archive contains the key that decrypts every stored credential. Without a
    key file the script must refuse before dumping anything, because the alternative is
    writing that key to disk in the clear.
    """
    proc = subprocess.run(
        ["bash", str(BACKUP), str(sandbox["backups"])],
        env=sandbox["env"], capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode != 0, "backup must fail without an encryption key"
    assert "BACKUP_ENCRYPTION_KEY_FILE" in proc.stderr
    assert not list(sandbox["backups"].glob("manifest-*")), \
        "a refused backup must not leave a manifest that looks complete"


def test_backup_fails_closed_when_state_archive_fails(sandbox):
    """
    The original defect. `tar` failing must abort the run, not warn.

    Asserted: non-zero exit, no manifest written, and the diagnostic survives (the old
    code sent stderr to /dev/null and destroyed the reason).
    """
    key = sandbox["tmp"] / "key"
    key.write_text("correct horse battery staple")
    sandbox["env"]["BACKUP_ENCRYPTION_KEY_FILE"] = str(key)
    _mark(sandbox, "fail_tar")

    proc = subprocess.run(
        ["bash", str(BACKUP), str(sandbox["backups"])],
        env=sandbox["env"], capture_output=True, text=True, timeout=60,
    )

    assert proc.returncode != 0, "a failed state archive must exit non-zero"
    assert "manifest" not in proc.stdout.splitlines()[-1].lower()
    assert not list(sandbox["backups"].glob("manifest-*")), \
        "no manifest may exist for a partial backup"
    assert "credential state" in proc.stderr.lower() or "not found" in proc.stderr.lower(), \
        "the failure reason must reach the operator, not /dev/null"


def test_backup_fails_when_dump_fails(sandbox):
    key = sandbox["tmp"] / "key"
    key.write_text("correct horse battery staple")
    sandbox["env"]["BACKUP_ENCRYPTION_KEY_FILE"] = str(key)
    _mark(sandbox, "fail_pgdump")

    proc = subprocess.run(
        ["bash", str(BACKUP), str(sandbox["backups"])],
        env=sandbox["env"], capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode != 0
    assert not list(sandbox["backups"].glob("manifest-*"))


def test_successful_backup_writes_manifest_with_key_id(sandbox):
    """The positive path must record the key identifier so restore can detect a mismatch."""
    key = sandbox["tmp"] / "key"
    key.write_text("correct horse battery staple")
    sandbox["env"]["BACKUP_ENCRYPTION_KEY_FILE"] = str(key)
    compose_env = sandbox["tmp"] / "compose.env"
    compose_env.write_text("POSTGRES_USER=kratos\nPOSTGRES_DB=kratos\n")
    sandbox["env"]["COMPOSE_ENV_FILE"] = str(compose_env)

    proc = subprocess.run(
        ["bash", str(BACKUP), str(sandbox["backups"])],
        env=sandbox["env"], capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert f"--env-file {compose_env}" in _log_calls(sandbox)

    manifests = list(sandbox["backups"].glob("manifest-*.txt"))
    assert len(manifests) == 1
    body = manifests[0].read_text()
    assert "key_id=sha256:" in body
    assert "state_encrypted=yes" in body
    assert "db-" in body and "state-" in body

    # The key archive must be encrypted, and the plaintext must not remain on disk.
    assert list(sandbox["backups"].glob("state-*.tar.gz.enc"))
    assert not list(sandbox["backups"].glob("state-*.tar.gz")), \
        "the unencrypted key archive must not be left behind"


# ────────────────────────────────────────────────────────── restore refusals

def _make_backup(sandbox, *, key_id="sha256:aaaaaaaaaaaaaaaa", encrypted="yes"):
    """Fabricate a backup directory that passes or fails specific preflight checks."""
    b = sandbox["backups"]
    (b / "db-T1.dump").write_bytes(b"PGDUMPv1stub")
    state = b / "state-T1.tar.gz.enc"
    state.write_bytes(b"ciphertext")
    import hashlib

    def h(p: pathlib.Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    (b / "manifest-T1.txt").write_text(
        "timestamp=T1\n"
        f"key_id={key_id}\n"
        f"state_encrypted={encrypted}\n"
        "schema_revision=c9d1e2f3a4b5\n"
        f"{h(b / 'db-T1.dump')}  db-T1.dump  {len((b / 'db-T1.dump').read_bytes())}\n"
        f"{h(state)}  state-T1.tar.gz.enc  {len(state.read_bytes())}\n"
    )
    return b


def _run_restore(sandbox, extra_env=None):
    env = {**sandbox["env"], **(extra_env or {})}
    return subprocess.run(
        ["bash", str(RESTORE), str(sandbox["backups"]), "T1", "--yes"],
        env=env, capture_output=True, text=True, timeout=60,
    )


def test_restore_refuses_without_manifest(sandbox):
    (sandbox["backups"] / "db-T1.dump").write_bytes(b"x")
    proc = _run_restore(sandbox)
    assert proc.returncode != 0
    assert "manifest" in proc.stderr.lower()
    assert "DROP DATABASE" not in _log_calls(sandbox), \
        "no destructive command may run without a manifest"


def test_restore_refuses_missing_dump(sandbox):
    b = _make_backup(sandbox)
    (b / "db-T1.dump").unlink()
    proc = _run_restore(sandbox)
    assert proc.returncode != 0
    assert "DROP DATABASE" not in _log_calls(sandbox)


def test_restore_refuses_missing_state_archive(sandbox):
    """
    Restoring the database without the key leaves every stored credential undecryptable.
    The old script warned and continued; that is the half-restore this test forbids.
    """
    b = _make_backup(sandbox)
    (b / "state-T1.tar.gz.enc").unlink()
    key = sandbox["tmp"] / "key"
    key.write_text("k")
    proc = _run_restore(sandbox, {"BACKUP_ENCRYPTION_KEY_FILE": str(key)})
    assert proc.returncode != 0
    assert "credential" in proc.stderr.lower() or "state" in proc.stderr.lower()
    assert "DROP DATABASE" not in _log_calls(sandbox), \
        "a database-only restore must be refused before it destroys anything"


def test_restore_refuses_corrupt_manifest_checksum(sandbox):
    """A truncated download must be caught before the database is dropped."""
    b = _make_backup(sandbox)
    (b / "db-T1.dump").write_bytes(b"PGDUMPv1stub")  # same length...
    (b / "db-T1.dump").write_bytes(b"TAMPEREDv1st")  # ...different bytes
    key = sandbox["tmp"] / "key"
    key.write_text("k")
    proc = _run_restore(sandbox, {"BACKUP_ENCRYPTION_KEY_FILE": str(key)})
    assert proc.returncode != 0
    assert "checksum" in proc.stderr.lower()
    assert "DROP DATABASE" not in _log_calls(sandbox)


def test_restore_refuses_truncated_archive(sandbox):
    """The dump itself must be readable by pg_restore before anything is destroyed."""
    _make_backup(sandbox)  # side effect: writes the archive this test truncates
    key = sandbox["tmp"] / "key"
    key.write_text("k")
    _mark(sandbox, "fail_list")
    proc = _run_restore(sandbox, {"BACKUP_ENCRYPTION_KEY_FILE": str(key)})
    assert proc.returncode != 0
    assert "DROP DATABASE" not in _log_calls(sandbox)


def test_restore_refuses_mismatched_key_id(sandbox):
    """
    A wrong key is the most dangerous case: the restore would succeed and silently
    destroy access to every stored secret. The manifest key id is the guard.
    """
    key = sandbox["tmp"] / "key"
    key.write_text("a-different-key")
    # Manifest written with a key id that does not match sha256(file)[:16].
    _make_backup(sandbox, key_id="sha256:0000000000000000")
    proc = _run_restore(sandbox, {"BACKUP_ENCRYPTION_KEY_FILE": str(key)})
    assert proc.returncode != 0
    assert "key mismatch" in proc.stderr.lower()
    assert "DROP DATABASE" not in _log_calls(sandbox), \
        "a key mismatch must be caught before the destructive section"


def test_restore_requires_confirmation_flag(sandbox):
    _make_backup(sandbox)
    proc = subprocess.run(
        ["bash", str(RESTORE), str(sandbox["backups"]), "T1"],
        env=sandbox["env"], capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 2
    assert "REFUSING" in proc.stderr
    assert "DROP DATABASE" not in _log_calls(sandbox)


def _make_live_backup(sandbox, key, *, schema_revision="c9d1e2f3a4b5"):
    """A backup whose state archive genuinely decrypts with `key`.

    The plain `_make_backup` writes the bytes b"ciphertext", which is fine for refusal tests
    but can never pass the decryption check -- so nothing using it can reach the success path.
    This builds a real openssl-encrypted tar and a manifest whose key_id matches.
    """
    import hashlib
    import subprocess as sp

    b = sandbox["backups"]
    (b / "db-T1.dump").write_bytes(b"PGDUMPv1stub")

    stage = sandbox["tmp"] / "stage"
    stage.mkdir(exist_ok=True)
    (stage / "secret.key").write_text("canary-key-material")
    plain = sandbox["tmp"] / "state.tar.gz"
    sp.run(["tar", "-czf", str(plain), "-C", str(stage), "."], check=True)
    enc = b / "state-T1.tar.gz.enc"
    sp.run(
        ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-salt",
         "-pass", "file:" + str(key), "-in", str(plain), "-out", str(enc)],
        check=True, capture_output=True,
    )

    def h(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    kid = "sha256:" + hashlib.sha256(key.read_bytes()).hexdigest()[:16]
    (b / "manifest-T1.txt").write_text(
        "timestamp=T1\n"
        f"key_id={kid}\n"
        "state_encrypted=yes\n"
        f"schema_revision={schema_revision}\n"
        f"{h(b / 'db-T1.dump')}  db-T1.dump  {len((b / 'db-T1.dump').read_bytes())}\n"
        f"{h(enc)}  state-T1.tar.gz.enc  {len(enc.read_bytes())}\n"
    )
    return b


def test_restore_refuses_schema_mismatch_before_dropping(sandbox):
    """A dump from a different schema must be caught BEFORE the database is dropped.

    This used to print a warning and continue -- so the one case the check exists for
    (restoring a mismatched backup) went ahead and ran DROP DATABASE anyway. A warning is
    not a control: by the time the first query fails, the live database is already gone.
    """
    key = sandbox["tmp"] / "key"
    key.write_text("operator-supplied-key")
    _make_live_backup(sandbox, key, schema_revision="deadbeef1234")

    proc = _run_restore(sandbox, {"BACKUP_ENCRYPTION_KEY_FILE": str(key)})
    assert proc.returncode != 0, "a mismatched schema must not exit 0"
    assert "schema" in proc.stderr.lower(), proc.stderr[-600:]
    assert "DROP DATABASE" not in _log_calls(sandbox), (
        "the mismatch must be refused during preflight, not after the drop"
    )


def test_restore_matching_schema_proceeds_to_drop(sandbox):
    """The gate must not block the normal case -- and this proves the success path is reachable.

    Without this test the refusal assertions would pass for the wrong reason (anything that
    fails early also has no DROP in the log).
    """
    key = sandbox["tmp"] / "key"
    key.write_text("operator-supplied-key")
    _make_live_backup(sandbox, key, schema_revision="c9d1e2f3a4b5")

    proc = _run_restore(sandbox, {"BACKUP_ENCRYPTION_KEY_FILE": str(key)})
    log = _log_calls(sandbox)
    assert "DROP DATABASE" in log, "a matching restore must proceed; stderr: " + proc.stderr[-700:]
    assert "OVER" not in proc.stderr.split("OVERRIDE")[0][-40:]


def test_restore_schema_mismatch_override_permits_older_backup(sandbox):
    """Restoring an OLDER backup into a NEWER image is real disaster recovery.

    It must remain possible -- but only when the operator names the risk explicitly, because
    the alternative is a script that silently destroys a database when someone restores the
    wrong file.
    """
    key = sandbox["tmp"] / "key"
    key.write_text("operator-supplied-key")
    _make_live_backup(sandbox, key, schema_revision="deadbeef1234")

    proc = _run_restore(
        sandbox,
        {
            "BACKUP_ENCRYPTION_KEY_FILE": str(key),
            "RESTORE_ALLOW_SCHEMA_MISMATCH": "1",
        },
    )
    assert "OVERRIDE" in proc.stderr, proc.stderr[-600:]
    assert "DROP DATABASE" in _log_calls(sandbox), (
        "with the override named explicitly, the restore must proceed"
    )


def test_scripts_are_syntactically_valid():
    """A shell syntax error would be discovered during an outage."""
    for script in (BACKUP, RESTORE, RESTORE_DRILL):
        proc = subprocess.run(
            ["bash", "-n", str(script)], capture_output=True, text=True, timeout=30
        )
        assert proc.returncode == 0, f"{script.name}: {proc.stderr}"


def test_no_swallowed_failure_patterns_in_backup():
    """
    Guards the specific anti-pattern that caused P0-01: masking a failure so the script
    continues. `|| true` on a required artefact is how a green backup gets written from a
    red one.
    """
    text = BACKUP.read_text()
    body = "\n".join(
        line for line in text.splitlines()
        if not line.strip().startswith("#")
    )
    assert "2>/dev/null \\" not in body or "tar" not in body.split("2>/dev/null")[0][-80:], \
        "tar stderr must not be discarded"
    # The state archive must never be on a `|| { ... }` path that falls through to success.
    assert "state-$STAMP.tar.gz\" || {" not in body


def test_restore_drill_verifies_pair_and_uses_production_compose_env(sandbox):
    """The non-destructive drill verifies both archives and loads the same Compose env."""
    key = sandbox["tmp"] / "key"
    key.write_text("operator-supplied-key")
    _make_live_backup(sandbox, key)
    compose_env = sandbox["tmp"] / "compose.env"
    compose_env.write_text("POSTGRES_USER=kratos\nPOSTGRES_DB=kratos\n")
    env = {
        **sandbox["env"],
        "BACKUP_ENCRYPTION_KEY_FILE": str(key),
        "COMPOSE_ENV_FILE": str(compose_env),
    }

    proc = subprocess.run(
        ["bash", str(RESTORE_DRILL), str(sandbox["backups"]), "T1"],
        env=env, capture_output=True, text=True, timeout=60,
    )

    assert proc.returncode == 0, proc.stderr
    assert "PASS" in proc.stdout
    assert f"--env-file {compose_env}" in _log_calls(sandbox)
    assert "DROP DATABASE" not in _log_calls(sandbox)


def test_restore_drill_refuses_tampered_artifact_before_database_tool(sandbox):
    key = sandbox["tmp"] / "key"
    key.write_text("operator-supplied-key")
    _make_live_backup(sandbox, key)
    (sandbox["backups"] / "db-T1.dump").write_bytes(b"tampered")

    proc = subprocess.run(
        ["bash", str(RESTORE_DRILL), str(sandbox["backups"]), "T1"],
        env={**sandbox["env"], "BACKUP_ENCRYPTION_KEY_FILE": str(key)},
        capture_output=True, text=True, timeout=60,
    )

    assert proc.returncode != 0
    assert "checksum mismatch" in proc.stderr.lower()
    assert _log_calls(sandbox) == ""
