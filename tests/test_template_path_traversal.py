"""Template corpus containment: a caller must not be able to point the scanner at the filesystem.

THE PROPERTY
`templates_root()` decides which directory the scanner parses as detection logic. If it can
be steered to `/etc`, `/root` or `/`, an attacker who influences that value makes the engine
parse arbitrary YAML as templates. Worse, the failure is SILENT: a truthy path means the scan
runs, against the wrong corpus, and reports nothing found -- which reads as "the target is
clean".

HISTORY
This file originally tested `nuclei_scan._resolve_corpus_root`, the removed third-party
adapter's resolver. When the adapter was deleted the tests failed en masse, and that is the
useful part: the property they guarded did not disappear with the code. On retargeting them to
the surviving implementation, `vuln_engine.templates_root` was found to accept `/etc`, `/root`,
`/` and `/tmp` outright. The tests were rewritten against the real guard, and the guard was
fixed.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from compliance_os import vuln_engine  # noqa: E402

PACKAGED = os.path.realpath(vuln_engine.PACKAGE_TEMPLATE_DIR)


class TestTraversalIsContained:
    @pytest.mark.parametrize("path", [
        "/etc",
        "/root",
        "/",
        "/tmp",
        "/proc/self/environ",
        "/var/lib/secret-templates",
        "../../etc",
        "/etc/passwd",
    ])
    def test_arbitrary_filesystem_paths_fall_back_to_the_packaged_corpus(self, path):
        """A hostile or mistaken override must degrade to the safe default.

        Falling back rather than raising is deliberate: a bad environment variable should
        not take the scanner offline, but it must never widen what gets parsed either.
        """
        resolved = vuln_engine.templates_root(path)
        assert resolved == PACKAGED, (
            "%r resolved to %r instead of the packaged corpus" % (path, resolved)
        )
        assert not resolved.startswith("/etc"), "the corpus must not live under /etc"

    def test_dot_dot_escape_from_the_packaged_root_is_refused(self):
        """`realpath` must defeat `..` climbing back out of a permitted root."""
        escape = os.path.join(PACKAGED, "..", "..", "..", "..", "etc")
        assert vuln_engine.templates_root(escape) == PACKAGED

    def test_a_symlink_out_of_the_corpus_is_refused(self, tmp_path):
        """realpath resolves symlinks, so a link pointing outside must not be followed."""
        link = tmp_path / "sneaky"
        try:
            link.symlink_to("/etc")
        except (OSError, NotImplementedError):
            pytest.skip("symlinks unavailable on this platform")
        assert vuln_engine.templates_root(str(link)) == PACKAGED


class TestLegitimateUseStillWorks:
    def test_the_packaged_corpus_is_accepted(self):
        assert vuln_engine.templates_root() == PACKAGED
        assert os.path.isdir(PACKAGED)

    def test_a_subdirectory_of_the_packaged_root_is_accepted(self):
        """Containment permits anything INSIDE the root, not only the root itself."""
        nested = os.path.join(PACKAGED, "nested")
        try:
            os.makedirs(nested, exist_ok=True)
            assert vuln_engine.templates_root(nested) == os.path.realpath(nested)
        finally:
            try:
                os.rmdir(nested)
            except OSError:
                pass

    def test_an_operator_declared_root_is_accepted(self, tmp_path, monkeypatch):
        """A deployment that ships its own corpus must still work.

        The env var is the documented extension point, so it has to be honoured -- and only
        it, which is what makes containment enforceable rather than advisory.
        """
        monkeypatch.setenv(vuln_engine.CORPUS_DIR_ENV, str(tmp_path))
        assert vuln_engine.templates_root(str(tmp_path)) == os.path.realpath(str(tmp_path))

    def test_the_corpus_still_loads_after_containment(self):
        """The guard must not have broken the real corpus."""
        templates, problems = vuln_engine.load_corpus()
        assert len(templates) >= 100, "the packaged corpus should still parse"
        assert not problems, problems
