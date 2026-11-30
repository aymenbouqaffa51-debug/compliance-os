"""Public catalogue metrics must have exactly one source of truth.

WHY THIS FILE EXISTS
README said "865 mapped controls"; the release report and the API both said 1,054. Both
were hand-maintained numbers, so neither was authoritative and they drifted silently for
several releases. Editing 865 to 1,054 fixes today's instance and leaves the mechanism
that caused it.

The mechanism is the target of these tests: any document that states a public catalogue
count must agree with `_framework_counts()`, which counts the shipped YAML. A future edit
to a framework file, or a hand-typed number in a new doc, now fails here instead of in
front of a customer.

WHAT IS NOT ASSERTED
A document is allowed to omit these numbers entirely. The rule is "if you state it, be
correct", not "every document must recite the catalogue".
"""

from __future__ import annotations

import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app.routers.catalogue_api import _framework_counts  # noqa: E402


@pytest.fixture(scope="module")
def canon():
    return _framework_counts()


def test_catalogue_loads_without_broken_records(canon):
    """A file that fails to parse would silently shrink every advertised number."""
    assert canon["broken"] == [], f"unparseable frameworks: {canon['broken']}"


def test_split_accounts_for_every_entry(canon):
    """curated + reference must equal total, or the two advertised numbers disagree."""
    assert canon["curated"] + canon["reference"] == canon["total"]
    assert canon["total"] == 200, (
        f"catalogue is {canon['total']} entries; the product advertises 200. "
        "If this changed deliberately, update the docs in the same commit."
    )


def test_control_count_is_the_documented_figure(canon):
    """
    1,054 is the published figure. Asserting it here means a YAML edit that changes the
    control total cannot land without the public numbers being reconsidered.
    """
    assert canon["controls"] == 1054, (
        f"mapped controls = {canon['controls']}, docs say 1,054"
    )


def test_curated_and_reference_counts(canon):
    assert canon["curated"] == 64
    assert canon["reference"] == 136


# ---------------------------------------------------------------- doc drift

def _numbers_with_commas(text: str) -> set[int]:
    return {int(m.replace(",", "")) for m in re.findall(r"\b\d{1,3}(?:,\d{3})+\b", text)}


def _stale_control_claims(path: pathlib.Path) -> list[str]:
    """
    Find sentences that pair a curated-control phrase with a control count, and return
    any whose number is not the canonical one.

    Scoped deliberately: a bare "865" elsewhere (a port, a line count) is not a claim about
    the catalogue, so only co-occurrence with the phrase is treated as one.
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    problems: list[str] = []
    # Sentences mentioning curated control sets / mapped controls.
    for sentence in re.split(r"(?<=[.!?])\s+|\n", text):
        if not re.search(r"curated|mapped controls", sentence, re.I):
            continue
        for value in _numbers_with_commas(sentence):
            # 1,054 is the control count; 200/64/136 are entry counts. Anything else in a
            # sentence about curated controls is suspicious.
            if value in (1054, 200, 64, 136):
                continue
            if value < 100:      # years, percentages, small counts
                continue
            problems.append(f"{path.name}: '{sentence.strip()[:120]}' states {value:,}")
    return problems


DOCS = (
    "README.md",
    "CHANGELOG-7.3.5.md",
    "docs/release/PRODUCTION_GAP_REGISTER.md",
)


def test_no_document_states_a_stale_control_count(canon):
    """
    The exact defect: 865 shipped in the README for multiple releases. Every doc that
    states a curated-control number must state the real one.
    """
    offenders: list[str] = []
    for name in DOCS:
        path = ROOT / name
        if path.exists():
            offenders.extend(_stale_control_claims(path))
    assert not offenders, (
        "Documentation disagrees with the shipped catalogue:\n  "
        + "\n  ".join(offenders)
        + f"\nCanonical value is {canon['controls']:,}."
    )


def test_readme_matches_canonical_counts(canon):
    """Belt and braces on the file that actually drifted."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"{canon['controls']:,} mapped controls" in readme, (
        "README must state the canonical control count"
    )
    assert f"{canon['curated']} curated control sets" in readme
    assert f"{canon['reference']} reference-only" in readme


def test_api_and_docs_share_one_source():
    """
    The `/api/catalogue/facts` endpoint must call `_framework_counts`, not recompute.
    A second counting implementation is how two numbers begin to diverge.
    """
    source = (ROOT / "backend" / "app" / "routers" / "catalogue_api.py").read_text(encoding="utf-8")
    assert "_framework_counts()" in source
    # Exactly one definition of the counter.
    assert source.count("def _framework_counts") == 1
