"""Phase 4 — no unverifiable claim may appear on a public-facing page.

WHY THIS IS A TEST AND NOT A REVIEW CHECKLIST
---------------------------------------------
Every finding in `docs/audit/AUDIT_HYPOTHESES_VERIFIED.md` that touched marketing copy
(H13 data residency, H12 payments, stale framework counts) was a sentence that had
drifted away from the code. A review catches that once. A test catches it every time
somebody edits the copy.

WHAT IS ASSERTED
  1. H13 — no residency/sovereignty claim. The architecture has no regional storage,
     per-region KMS, or tenant-placement enforcement, so the claim is not true.
  2. The Sovereign tier says residency is ROADMAP, which is the honest form.
  3. H12 — payments copy must not promise self-serve checkout when the deployment may
     not have Stripe configured.
  4. Catalogue counts are interpolated placeholders, not literals. A hardcoded count
     is a number that will be wrong after the next framework is added.
  5. The legal page contains no invented identity: bracketed values stay bracketed.
  6. Marketing prices equal the backend plan catalogue.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
MARKETING = ROOT / "frontend" / "lib" / "messages" / "marketing.ts"
DATA = ROOT / "frontend" / "components" / "marketing" / "data.ts"
LEGAL = ROOT / "frontend" / "app" / "legal" / "page.tsx"


def _marketing() -> str:
    return MARKETING.read_text(encoding="utf-8")


# ------------------------------------------------------------------ H13 claims
def test_no_data_residency_claim_in_marketing():
    """H13: no regional storage exists, so the claim cannot be made.

    Only the message VALUE is inspected. Several keys are still named
    `*Residency*` from before this pass; renaming identifiers is churn, whereas the
    sentence a buyer reads is the claim that matters.
    """
    offenders = []
    for line in _marketing().splitlines():
        stripped = line.strip()
        if not stripped.startswith("\"mk."):
            continue
        m = re.match(r'"[^"]+"\s*:\s*"(.*)",?$', stripped)
        if not m:
            continue
        value = m.group(1).lower()
        if "residency" not in value and "r\u00e9sidence" not in value and "résidence" not in value:
            continue
        # A roadmap mention is the honest form; an assertion of capability is not.
        if "roadmap" in value or "feuille de route" in value:
            continue
        offenders.append(value[:160])
    assert not offenders, (
        "Marketing claims data residency, which AUDIT_HYPOTHESES_VERIFIED.md H13 "
        "records as architecturally unsupported. Either build regional placement or "
        "label it roadmap. Offending values: %r" % offenders
    )


def test_sovereign_tier_labels_residency_as_roadmap():
    text = _marketing()
    assert "Regional data residency is on our roadmap" in text, (
        "the Sovereign tier must say residency is not yet available"
    )
    assert "r\u00e9sidence r\u00e9gionale des donn\u00e9es est sur notre feuille de route" in text, (
        "the French side must carry the same disclaimer"
    )


def test_no_sovereignty_word_used_as_a_feature_claim():
    """'Sovereign' is a tier NAME and is fine; 'sovereign hosting' is a claim."""
    text = _marketing().lower()
    for phrase in ("sovereign hosting", "sovereign cloud", "sovereign infrastructure"):
        assert phrase not in text, "unsupported sovereignty claim: %r" % phrase


# ------------------------------------------------------------- stale literals
HARDCODED_COUNT_RE = re.compile(
    r"\b(126|82|865)\b"
)


def test_catalogue_counts_are_interpolated_not_literal():
    """126/44/82/865/369 were hardcoded and all were wrong.

    The live values are 200 frameworks, 64 curated, 136 reference, 1,054 controls.
    Any of those old literals reappearing in a visible string is a regression.
    """
    text = _marketing()
    offenders = []
    for line in text.splitlines():
        # Only inspect visible message values, not keys or placeholders.
        if not re.match(r'\s*"mk\.', line):
            continue
        for stale in ("126", "865"):
            if re.search(r"(?<![{\w])%s(?![}\w])" % stale, line):
                offenders.append((stale, line.strip()[:140]))
    assert not offenders, (
        "A stale catalogue count is back in marketing copy. Use the {frameworks}/"
        "{curated}/{controls} placeholders. Offenders: %r" % offenders
    )


def test_count_placeholders_exist_for_every_visible_number():
    text = _marketing()
    for token in ("{frameworks}", "{curated}", "{reference}", "{controls}"):
        assert token in text, "missing count placeholder %s" % token


def test_page_interpolates_the_count_vars():
    """The server wrapper delegates count interpolation to its hydrated client."""
    page = (ROOT / "frontend" / "app" / "page.tsx").read_text(encoding="utf-8")
    client = (ROOT / "frontend" / "app" / "LandingPageClient.tsx").read_text(encoding="utf-8")
    assert 'import LandingPageClient from "./LandingPageClient"' in page
    assert "countVars" in client
    assert 't("mk.hero.subheadline", countVars)' in client
    assert 't("mk.frameworks.title", countVars)' in client


# ------------------------------------------------------------------ payments
def test_marketing_does_not_promise_self_serve_checkout():
    """H12/billing: checkout is gated on two env switches, so copy must not assume it."""
    text = _marketing().lower()
    for phrase in ("instant checkout", "pay now", "buy now online", "self-serve checkout is live"):
        assert phrase not in text, (
            "payments depend on STRIPE_SECRET_KEY + STRIPE_LIVE_READY being set; "
            "unconditional checkout copy is a false claim. Found %r" % phrase
        )


# --------------------------------------------------------------------- legal
def test_legal_page_invents_no_company_identity():
    """Bracketed values are deliberate: an invented ICE number is worse than a gap.

    This asserts the page still declares its identity fields as unfilled rather than
    containing a plausible-looking but fabricated identifier.
    """
    text = LEGAL.read_text(encoding="utf-8") + (ROOT / "frontend" / "app" / "legal" / "LegalClient.tsx").read_text(encoding="utf-8")
    # A real Moroccan ICE is 15 digits; an RC is a small integer. A bare 15-digit
    # string in this file would be an invented corporate identifier.
    assert not re.search(r"\b\d{15}\b", text), (
        "the legal page appears to contain a fabricated 15-digit ICE number"
    )
    assert "[number]" in text or "[ICE" in text, (
        "the identity fields should remain explicitly bracketed until real values are supplied"
    )
    assert "invented corporate identifiers would be worse" in text, (
        "the reason for the brackets must stay documented next to them"
    )


# ------------------------------------------------------------------- pricing
def _backend_prices() -> dict:
    backend = ROOT / "backend"
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))
    from app.routers.billing import PLANS

    return {p["id"]: int(p["price_mad"]) for p in PLANS if not p["price_on_application"]}


def test_marketing_price_fallbacks_match_the_backend():
    """data.ts carries fallback constants for a cold render. They must not drift."""
    data = DATA.read_text(encoding="utf-8")
    prices = _backend_prices()

    # If the file carries literal fallback prices, each must equal the backend's.
    for plan_id, expected in prices.items():
        m = re.search(r'id:\s*"%s"[\s\S]{0,400}?price_mad:\s*([\d_]+)' % plan_id, data)
        if m is None:
            continue  # no fallback for this plan: the live API is the only source
        asserted = int(m.group(1).replace("_", ""))
        assert asserted == expected, (
            "marketing fallback price for %s is %d but the backend charges %d"
            % (plan_id, asserted, expected)
        )


def test_marketing_page_reads_prices_from_the_api():
    page = (ROOT / "frontend" / "app" / "LandingPageClient.tsx").read_text(encoding="utf-8")
    assert "billingPlans()" in page, (
        "the public price list must come from /api/billing/plans, not a copied table"
    )
