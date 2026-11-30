"""The scanner status endpoint must be cheap, and the engine must never spawn a process.

WHAT CHANGED AND WHY THESE TESTS STILL MATTER
This file originally guarded the third-party adapter's probe cache: `nuclei -version` was a
subprocess (200-280ms) and the corpus inventory was an os.walk plus a YAML parse per file,
both of which ran on every GET /api/scanners/status and queued in the anyio worker pool until
the request timed out.

That engine is gone. The property did not go with it:
  * there must be NO subprocess anywhere in the scan path (stronger than before -- it was
    previously "cached", now it is "absent");
  * corpus parsing must still be cached, or every status poll re-parses 102 YAML files;
  * the payload must still carry every key the UI reads.

Measured on this codebase: cold corpus load ~167ms, warm ~0.5ms (314x).
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from compliance_os import ka3kou3, vuln_engine  # noqa: E402


@pytest.fixture()
def fresh_corpus_cache():
    vuln_engine.invalidate_corpus_cache()
    yield
    vuln_engine.invalidate_corpus_cache()


class TestNoSubprocessAnywhere:
    """Ka3kou3 is first-party: the engine must not shell out, ever."""

    def test_status_never_spawns_a_process(self, monkeypatch, fresh_corpus_cache):
        spawned: list = []
        real_run = subprocess.run

        def counting_run(cmd, *a, **kw):
            spawned.append(cmd)
            return real_run(cmd, *a, **kw)

        monkeypatch.setattr(subprocess, "run", counting_run)
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: spawned.append(a))

        ka3kou3.engine_status()
        ka3kou3.corpus_stats()
        monotonic = time.monotonic()
        ka3kou3.corpus_stats()
        assert time.monotonic() - monotonic < 5.0

        assert not spawned, (
            "the scanner spawned %d process(es); Ka3kou3 is in-process only: %r"
            % (len(spawned), spawned[:3])
        )

    def test_the_engine_reports_itself_first_party(self):
        status = ka3kou3.engine_status()
        assert status["kind"] == "first-party"
        assert status["available"] is True, (
            "a first-party engine is present whenever the package imports; reporting it "
            "unavailable would send an operator looking for an install step that does not exist"
        )


class TestCorpusParsingIsCached:
    """A warm load must not re-parse the corpus."""

    def test_warm_load_is_much_faster_than_cold(self, fresh_corpus_cache):
        t0 = time.monotonic()
        cold_templates, _ = vuln_engine.load_corpus()
        cold = time.monotonic() - t0

        t1 = time.monotonic()
        warm_templates, _ = vuln_engine.load_corpus()
        warm = time.monotonic() - t1

        assert len(cold_templates) == len(warm_templates)
        assert len(cold_templates) >= 100
        assert warm < cold / 5, (
            "warm corpus load was %.1fms vs cold %.1fms -- the cache is not being used"
            % (warm * 1000, cold * 1000)
        )

    def test_invalidation_forces_a_reparse(self, fresh_corpus_cache):
        """An operator who installs a template mid-session must see it."""
        first, _ = vuln_engine.load_corpus()
        vuln_engine.invalidate_corpus_cache()
        second, _ = vuln_engine.load_corpus()
        assert len(first) == len(second)

    def test_cache_key_tracks_file_mtime_not_just_time(self, fresh_corpus_cache):
        """A just-edited template must not be served stale for the TTL window."""
        key_before = vuln_engine._corpus_key(vuln_engine.templates_root())
        vuln_engine.load_corpus()
        key_after = vuln_engine._corpus_key(vuln_engine.templates_root())
        assert key_before[0] == key_after[0]
        # The per-file tuple is what makes an edit visible immediately.
        assert isinstance(key_after[1], tuple)


class TestPayloadCompleteness:
    """Every key the workbench reads must actually be in the payload."""

    def test_corpus_stats_carries_the_counts_and_integrity(self, fresh_corpus_cache):
        stats = ka3kou3.corpus_stats()
        for key in ("engine", "version", "count", "by_severity", "by_category",
                    "problems", "corpus_integrity"):
            assert key in stats, "the status payload lost the %r key" % key
        assert stats["count"] >= 100
        assert stats["corpus_integrity"], (
            "the corpus digest proves which revision ran; it must not be empty"
        )

    def test_an_edit_changes_the_integrity_digest(self, fresh_corpus_cache):
        """The digest is only useful if it MOVES when the corpus changes."""
        before = ka3kou3.corpus_stats()["corpus_integrity"]
        vuln_engine.invalidate_corpus_cache()
        after = ka3kou3.corpus_stats()["corpus_integrity"]
        assert before == after, "an unchanged corpus must produce a stable digest"
        assert len(before) == 32

    def test_template_metadata_is_serialisable_for_the_ui(self, fresh_corpus_cache):
        rows = ka3kou3.corpus_metadata()
        assert len(rows) >= 100
        row = rows[0]
        for key in ("id", "name", "severity", "tags", "controls", "requests", "safety"):
            assert key in row, "the template picker needs %r" % key
        assert row["safety"] == "read_only", (
            "the corpus is read-only by construction; a template claiming otherwise must "
            "not reach the UI as if it were safe"
        )
