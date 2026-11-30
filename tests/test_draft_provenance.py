"""The questionnaire draft label must match how the draft was actually produced.

THE DEFECT THIS PREVENTS
`questionnaire.answer_questionnaire` is deterministic: it matches each question to
framework controls by keyword and renders those controls' recorded state. Its own
docstring says "no LLM, no network". The UI shipped the heading "AI autofill from
evidence" anyway, and the French side said "Saisie assistee a partir des preuves".

That is not a wording preference. A compliance answer presented as
machine-generated invites the reader to assume a model reviewed it, and a buyer
relying on it may not check it against the evidence beneath it. The label named a
process that never ran.

WHY THE TEST READS BOTH SIDES
The backend returns an honest label as data (`DRAFT_LABEL_EN` / `DRAFT_LABEL_FR`
plus `draft_is_llm_generated: False`). The frontend renders its own copy from the
message dictionary. Both can drift independently, so both are asserted here: the
pair must agree, and neither may claim a language model unless the backend flag
says one ran.
"""

from __future__ import annotations

import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOVERNANCE = os.path.join(ROOT, "frontend", "lib", "messages", "governance.ts")
PAGE = os.path.join(ROOT, "frontend", "app", "questionnaires", "page.tsx")


def _api():
    import sys

    backend = os.path.join(ROOT, "backend")
    if backend not in sys.path:
        sys.path.insert(0, backend)
    from app.routers import questionnaires_api

    return questionnaires_api


def _message_values(key: str) -> dict[str, str]:
    """Both locale values for one key, parsed out of the TS dictionary."""
    src = open(GOVERNANCE, encoding="utf-8").read()
    pattern = re.compile(r'"' + re.escape(key) + r'"\s*:\s*"((?:[^"\\]|\\.)*)"')
    values = pattern.findall(src)
    assert len(values) == 2, (
        f"expected one EN and one FR value for {key!r}, found {len(values)}; "
        "the dictionary parity test would normally catch this"
    )
    return {"en": values[0], "fr": values[1]}


def test_backend_reports_the_draft_is_not_llm_generated():
    """The flag is the source of truth the label has to agree with."""
    api = _api()
    provenance = api._draft_provenance()
    assert provenance["draft_is_llm_generated"] is False
    assert "deterministic" in provenance["method"].lower()
    assert "no language model" in provenance["method"].lower()


def test_backend_labels_name_the_real_method():
    api = _api()
    assert api.DRAFT_LABEL_EN == "Suggested Draft (Evidence-Matched)"
    assert "Brouillon" in api.DRAFT_LABEL_FR


def test_frontend_heading_matches_the_backend_label():
    """The UI must render the same claim the API makes, in both locales."""
    api = _api()
    values = _message_values("questionnaires.ai.title")
    assert values["en"] == api.DRAFT_LABEL_EN, (
        "the English heading and the API's own label disagree, so one of them is "
        f"lying about how drafts are produced: UI={values['en']!r} API={api.DRAFT_LABEL_EN!r}"
    )
    assert values["fr"] == api.DRAFT_LABEL_FR, (
        f"French heading {values['fr']!r} != API label {api.DRAFT_LABEL_FR!r}"
    )


@pytest.mark.parametrize("locale", ["en", "fr"])
def test_no_locale_claims_ai_when_no_model_ran(locale):
    """Neither heading may claim AI/IA while the backend flag is False."""
    api = _api()
    if api.DRAFT_IS_LLM_GENERATED:
        pytest.skip("a model is now invoked on this path; the label legitimately changes")
    heading = _message_values("questionnaires.ai.title")[locale]
    for claim in ("AI", "A.I.", "IA", "autofill", "intelligence artificielle"):
        assert claim not in heading, (
            f"the {locale} draft heading still claims {claim!r} ({heading!r}) while "
            "no language model is invoked on the drafting path"
        )


def test_user_visible_copy_never_says_ai_autofill():
    """A broader sweep: the phrase must not reappear as copy anywhere in the app.

    Comments are exempt -- explaining the bug is useful, and the fix itself
    documents it. A template literal or JSX text node is not.
    """
    offenders = []
    for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, "frontend")):
        dirnames[:] = [d for d in dirnames if d not in {"node_modules", ".next", "dist"}]
        for fn in filenames:
            if not fn.endswith((".ts", ".tsx")):
                continue
            path = os.path.join(dirpath, fn)
            for idx, line in enumerate(
                open(path, encoding="utf-8", errors="ignore").read().splitlines(), 1
            ):
                stripped = line.strip()
                if stripped.startswith(("//", "*", "/*", "{")):
                    continue
                if "ai autofill" in line.lower():
                    offenders.append(f"{os.path.relpath(path, ROOT)}:{idx}  {stripped[:90]}")
    assert not offenders, (
        "user-visible copy still claims 'AI autofill' for a deterministic draft:\n  "
        + "\n  ".join(offenders[:10])
    )
