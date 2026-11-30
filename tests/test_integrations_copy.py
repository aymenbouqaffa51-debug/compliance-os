"""The integrations console must never advertise a source it has no copy for.

WHY THIS EXISTS
The integrations screen is fed by `GET /api/integrations`, whose provider list is
derived from the check YAML catalogues. That makes the backend free to add a
fourteenth provider — and the moment it does, the React page will try to render
`t("int.p.<id>.name")`, resolve nothing, and print the raw key at a paying
customer.

That failure is invisible to TypeScript (`t` accepts a plain string because keys are
built dynamically for API enums) and invisible to the copy lint (a missing key is
not a banned word). So it is asserted here, against the real catalogue module:

  * every id in `integration_catalog.PROVIDER_IDS` has `int.p.<id>.name`,
    `int.p.<id>.value` and `int.p.<id>.permissions` in BOTH locales;
  * every category in `integration_catalog.CATEGORIES` has an `int.cat.<category>`
    key, because the filter tabs are drawn from the catalogue too;
  * EN and FR agree on the whole `int.*` key set, and no `int.*` value is empty;
  * no provider copy is still English inside the French block (a heuristic: a
    French value containing a run of three English function words fails).

A provider deliberately shipped without UI copy can be listed in `ALLOW_MISSING`
with a reason — an explicit exception a reviewer can see, rather than a silent
raw key on a page.
"""

from __future__ import annotations

import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULE = os.path.join(ROOT, "frontend", "lib", "messages", "integrations.ts")

# Providers that may legitimately exist on the backend with no card in this UI.
# Empty today: all thirteen are rendered.
ALLOW_MISSING: dict[str, str] = {}


def _blocks() -> dict[str, str]:
    """The `en: {...}` and `fr: {...}` object bodies, by brace matching."""
    src = open(MODULE, encoding="utf-8").read()
    out: dict[str, str] = {}
    for loc in ("en", "fr"):
        i = src.find(loc + ": {")
        if i < 0:
            continue
        j = src.index("{", i)
        depth = 0
        for k in range(j, len(src)):
            if src[k] == "{":
                depth += 1
            elif src[k] == "}":
                depth -= 1
                if depth == 0:
                    out[loc] = src[j + 1 : k]
                    break
    return out


def _pairs(body: str) -> dict[str, str]:
    """`"key": "value"` pairs. Keys built as `"a" + ".b"` are joined first."""
    body = re.sub(r'"\s*\+\s*"', "", body)
    out: dict[str, str] = {}
    for m in re.finditer(r'"([A-Za-z][\w.\-]*)"\s*:\s*"((?:[^"\\]|\\.)*)"', body):
        out[m.group(1)] = m.group(2)
    # Values continued on the next line (a bare `"key":` followed by a string
    # literal) are the normal style in these modules; catch those too.
    for m in re.finditer(r'"([A-Za-z][\w.\-]*)"\s*:\s*\n\s*"((?:[^"\\]|\\.)*)"', body):
        out.setdefault(m.group(1), m.group(2))
    return out


@pytest.fixture(scope="module")
def copy() -> tuple[dict[str, str], dict[str, str]]:
    if not os.path.exists(MODULE):
        pytest.fail(f"missing {MODULE}; the integrations console has no copy module")
    blocks = _blocks()
    assert "en" in blocks and "fr" in blocks, (
        "integrations.ts must define both an `en:` and an `fr:` object"
    )
    return _pairs(blocks["en"]), _pairs(blocks["fr"])


@pytest.fixture(scope="module")
def catalogue():
    """The real catalogue module, so this test cannot drift from the backend."""
    import sys

    backend = os.path.join(ROOT, "backend")
    if backend not in sys.path:
        sys.path.insert(0, backend)
    from app import integration_catalog  # noqa: PLC0415

    return integration_catalog


# --------------------------------------------------------------- provider copy


def test_every_catalogued_provider_has_english_copy(copy, catalogue):
    en, _ = copy
    missing = [
        f"int.p.{pid}.{field}"
        for pid in catalogue.PROVIDER_IDS
        for field in ("name", "value", "permissions")
        if f"int.p.{pid}.{field}" not in en and pid not in ALLOW_MISSING
    ]
    assert not missing, (
        "The integrations page renders these keys for a provider the backend "
        f"advertises, so a user would see the raw key instead of words: {missing}. "
        "Add them to frontend/lib/messages/integrations.ts, or list the provider "
        "in ALLOW_MISSING with a reason."
    )


def test_every_catalogued_provider_has_french_copy(copy, catalogue):
    _, fr = copy
    missing = [
        f"int.p.{pid}.{field}"
        for pid in catalogue.PROVIDER_IDS
        for field in ("name", "value", "permissions")
        if f"int.p.{pid}.{field}" not in fr and pid not in ALLOW_MISSING
    ]
    assert not missing, (
        f"A French user would see a raw key for: {missing}"
    )


def test_every_catalogued_category_has_a_label(copy, catalogue):
    en, fr = copy
    missing = [
        c for c in catalogue.CATEGORIES
        if f"int.cat.{c}" not in en or f"int.cat.{c}" not in fr
    ]
    assert not missing, (
        f"The category filter tabs are drawn from the backend catalogue, so these "
        f"categories need `int.cat.<id>` in both locales: {missing}"
    )


def test_no_orphan_provider_copy(copy, catalogue):
    """A card for a provider the backend no longer advertises is dead copy."""
    en, _ = copy
    known = set(catalogue.PROVIDER_IDS)
    orphans = sorted(
        {
            k.split(".")[2]
            for k in en
            if k.startswith("int.p.") and len(k.split(".")) == 4
        }
        - known
    )
    # `workspace` is the legacy alias the API still accepts but does not advertise;
    # it has no card and therefore no copy, so it cannot appear as an orphan here.
    assert not orphans, (
        f"integrations.ts carries copy for providers the backend no longer lists: "
        f"{orphans}. Remove it, or the catalogue and the UI have diverged."
    )


# ------------------------------------------------------------------- integrity


def test_key_sets_are_identical(copy):
    en, fr = copy
    missing_fr = sorted(set(en) - set(fr))
    orphan_fr = sorted(set(fr) - set(en))
    assert not missing_fr, f"keys with no French translation: {missing_fr}"
    assert not orphan_fr, f"French keys with no English counterpart: {orphan_fr}"


def test_no_empty_values(copy):
    en, fr = copy
    empty = [f"{loc}:{k}" for loc, d in (("en", en), ("fr", fr)) for k, v in d.items() if not v.strip()]
    assert not empty, f"empty message values render as a blank control: {empty}"


# A short list of English function words that do not appear in French prose.
# Used only on the long-form provider copy, where an untranslated paste is the
# realistic mistake — not on labels such as "Cloud" or "Kubernetes", which are
# the same word in both languages and must stay that way.
_ENGLISH_MARKERS = re.compile(
    r"\b(the|and|with|your|from|without|into|across|whether|rather|than|this|that|these|their|there)\b",
    re.I,
)


@pytest.mark.parametrize("field", ["value", "permissions"])
def test_french_provider_copy_is_not_english(copy, catalogue, field):
    _, fr = copy
    offenders = []
    for pid in catalogue.PROVIDER_IDS:
        value = fr.get(f"int.p.{pid}.{field}", "")
        hits = _ENGLISH_MARKERS.findall(value)
        # One marker can be a proper noun or a technical term ("the AWS-managed
        # policy" would be a paste; "ReadOnlyAccess" is not matched). Two distinct
        # function words in a French sentence is a paste.
        if len({h.lower() for h in hits}) >= 2:
            offenders.append((pid, sorted({h.lower() for h in hits})))
    assert not offenders, (
        f"French `int.p.*.{field}` values still read as English: {offenders}. "
        "A French operator must not be handed English prose on the integrations screen."
    )


def test_provider_names_are_not_bare_identifiers(copy, catalogue):
    """A name of `google_workspace` is a raw enum leaking into a heading."""
    en, fr = copy
    bad = [
        (loc, pid, en.get(f"int.p.{pid}.name") if loc == "en" else fr.get(f"int.p.{pid}.name"))
        for pid in catalogue.PROVIDER_IDS
        for loc in ("en", "fr")
        if (en if loc == "en" else fr).get(f"int.p.{pid}.name", "").strip() == pid
    ]
    assert not bad, f"provider display names are raw ids: {bad}"
