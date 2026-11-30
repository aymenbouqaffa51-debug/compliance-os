"""The nightly audit-chain verifier task.

WHY THIS FILE EXISTS
--------------------
This task had NO test at all, and that is precisely how a serious defect shipped:
``worker.py`` ended up with ``verify_all_ledgers`` defined TWICE. The second
definition shadowed the first, and Celery binds by task NAME, so the surviving
implementation was the one that called a function that does not exist. It caught the
exception per client, appended a "skipped" entry, and returned a cheerful
``clients_checked: 0`` with ``ledgers_broken: 0``.

An independent verifier found it. The lesson is not "be careful" -- it is that a task
whose whole purpose is to detect dishonesty must itself be tested for it, or it becomes
the dishonesty.

These tests therefore assert three things:
  1. exactly ONE definition exists (catches the shadowing class of bug mechanically);
  2. the resolved task actually delegates to ``audit_chain``;
  3. a broken chain RAISES rather than returning zeros.
"""

from __future__ import annotations

import inspect
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import worker  # noqa: E402


class TestSingleDefinition:
    """The shadowing bug, caught structurally rather than by reading."""

    def test_task_name_is_defined_exactly_once(self):
        source = (_BACKEND / "app" / "worker.py").read_text(encoding="utf-8")
        count = source.count("def verify_all_ledgers")
        assert count == 1, (
            "verify_all_ledgers is defined %d times in worker.py. A duplicate shadows "
            "the earlier definition and Celery binds by task name, so which one runs "
            "depends on file order -- exactly how a verifier that checks nothing got "
            "shipped." % count
        )

    def test_no_duplicate_celery_task_names(self):
        """A duplicate name is silently accepted by Celery and last-one-wins."""
        source = (_BACKEND / "app" / "worker.py").read_text(encoding="utf-8")
        import re

        names = re.findall(r'@celery\.task\(name="([^"]+)"', source)
        duplicates = sorted({n for n in names if names.count(n) > 1})
        assert not duplicates, (
            "these task names are declared more than once, so an earlier handler is "
            "dead code that looks live: %r" % duplicates
        )


class TestResolvedTask:
    def test_resolves_to_the_audit_chain_implementation(self):
        fn = worker.celery.tasks["app.worker.verify_all_ledgers"].run
        assert fn.__code__.co_firstlineno < 600, (
            "the bound task resolves to line %d; the audit-chain implementation is the "
            "one near line 326. A high line number means a later duplicate won."
            % fn.__code__.co_firstlineno
        )

    def test_delegates_to_audit_chain(self):
        fn = worker.celery.tasks["app.worker.verify_all_ledgers"].run
        src = inspect.getsource(fn)
        assert "audit_chain" in src
        assert "verify_all_tenants" in src

    def test_does_not_reference_a_nonexistent_workspace_loader(self):
        """The shadowing version called ``registry.Workspace.load()``, which does not
        exist. It swallowed the AttributeError per client and reported success."""
        fn = worker.celery.tasks["app.worker.verify_all_ledgers"].run
        src = inspect.getsource(fn)
        assert "Workspace.load" not in src


class TestFailsLoudly:
    def test_broken_chain_raises_rather_than_returning_zeros(self, monkeypatch):
        """The whole point: a tampered chain must fail the task, not be counted."""
        from app import audit_chain

        monkeypatch.setattr(
            audit_chain,
            "verify_all_tenants",
            lambda db, models: {
                "ok": False,
                "tenants_checked": 2,
                "records_verified": 41,
                "broken": [{"tenant_id": "t1", "broken_at": 17, "reason": "hash mismatch"}],
            },
        )

        with pytest.raises(RuntimeError) as exc:
            worker.celery.tasks["app.worker.verify_all_ledgers"].run()

        msg = str(exc.value)
        assert "audit chain integrity failure" in msg
        assert "hash mismatch" in msg

    def test_healthy_chain_returns_real_counts(self, monkeypatch):
        """Non-vacuity: success must report the records it actually verified."""
        from app import audit_chain

        monkeypatch.setattr(
            audit_chain,
            "verify_all_tenants",
            lambda db, models: {
                "ok": True,
                "tenants_checked": 3,
                "records_verified": 128,
                "broken": [],
            },
        )

        out = worker.celery.tasks["app.worker.verify_all_ledgers"].run()
        assert out["tenants_checked"] == 3
        assert out["records_verified"] == 128
        assert out["chains_broken"] == 0

    def test_empty_chains_are_legitimate(self, monkeypatch):
        """A freshly-registered tenant has an empty chain. 5 tenants / 0 records is
        real, not a bug -- my first version of this test asserted otherwise and was
        wrong. Non-vacuity is proven by the healthy-chain test above instead."""
        from app import audit_chain

        monkeypatch.setattr(
            audit_chain,
            "verify_all_tenants",
            lambda db, models: {
                "ok": True, "tenants_checked": 5, "records_verified": 0, "broken": [],
            },
        )

        out = worker.celery.tasks["app.worker.verify_all_ledgers"].run()
        assert out["tenants_checked"] == 5
        assert out["records_verified"] == 0
        assert out["chains_broken"] == 0

    def test_task_has_no_skip_path(self):
        """The shipped bug skipped every client and reported zero broken.

        The durable guarantee is that there is no skip path at all: either the chain
        is verified, or the task raises. A `skipped` key reappearing would mean the
        silent-success failure mode came back.
        """
        fn = worker.celery.tasks["app.worker.verify_all_ledgers"].run
        src = inspect.getsource(fn)
        assert "skipped" not in src
        assert "Workspace.load" not in src
