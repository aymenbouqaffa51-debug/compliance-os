"""Public catalogue facts: real counts the marketing surface renders.

WHY THIS ENDPOINT EXISTS
------------------------
The landing page hard-coded "126 standards, 44 curated, 82 reference" and a fabricated
`PREVIEW` block of readiness percentages, CVE queue and audit hashes. Two problems, and
the second is the serious one:

  1. The numbers were STALE. The real catalogue is 200 records (64 curated, 136
     reference), so the page understated the product by a third.

  2. The `PREVIEW` telemetry was invented. Invented readiness percentages, invented
     CVE-2024-3400 rows against invented hostnames, invented SHA-256 audit hashes. A
     buyer reads a product screenshot as a claim; fabricating the claim is the one thing
     a compliance vendor cannot afford.

So the counts become a real, cacheable, UNAUTHENTICATED read of the shipped catalogue --
counts only, no customer data -- and the invented telemetry is removed from the page
entirely rather than relabelled.

WHY UNAUTHENTICATED IS SAFE HERE
--------------------------------
It returns aggregate counts over files that ship inside the product image. There is no
tenant, no customer, no credential and no per-account information in it, and the marketing
page needs it before anyone has logged in. Nothing here is scoped by tenant because
nothing here belongs to a tenant.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter

from compliance_os import checks as check_engine
from compliance_os import registry, vuln_engine

logger = logging.getLogger("kratossec.catalogue")

router = APIRouter(prefix="/api/catalogue", tags=["catalogue"])


def _framework_counts() -> dict:
    """Count the shipped catalogue by its DECLARED type, not by guessing.

    `catalogue_type` is now explicit on every record (see
    scripts/normalise_framework_metadata.py), so this reads the declaration rather than
    inferring from whether controls exist. That matters: the two would diverge the moment
    a curated framework legitimately had no controls, and the page would then advertise a
    count the library does not agree with.
    """
    curated = 0
    reference = 0
    controls = 0
    categories: dict[str, int] = {}
    regions: dict[str, int] = {}
    healthy = 0
    broken: list[str] = []

    for framework_id in registry.framework_ids():
        try:
            framework = registry.load_framework(framework_id)
        except Exception:  # noqa: BLE001 - a bad data file must not break the page
            broken.append(framework_id)
            continue
        healthy += 1
        declared = getattr(framework, "catalogue_type", None) or (
            "curated" if framework.controls else "reference"
        )
        if declared == "curated":
            curated += 1
            controls += len(framework.controls)
        else:
            reference += 1
        category = getattr(framework, "category", "") or "other"
        categories[category] = categories.get(category, 0) + 1
        region = getattr(framework, "region", "") or "global"
        regions[region] = regions.get(region, 0) + 1

    return {
        "total": healthy,
        "curated": curated,
        "reference": reference,
        "controls": controls,
        "categories": dict(sorted(categories.items())),
        "regions": dict(sorted(regions.items())),
        "broken": broken,
    }


def _check_counts() -> dict:
    """Count the executable check packs by provider."""
    try:
        loaded = check_engine.load_checks()
    except Exception:  # noqa: BLE001
        logger.exception("could not load the technical check catalogue")
        return {"total": 0, "providers": 0, "by_provider": {}}

    by_provider: dict[str, int] = {}
    for check in loaded:
        provider = getattr(check, "source", "") or "unknown"
        by_provider[provider] = by_provider.get(provider, 0) + 1

    return {
        "total": len(loaded),
        "providers": len(by_provider),
        "by_provider": dict(sorted(by_provider.items(), key=lambda kv: -kv[1])),
    }


def _vulnerability_counts() -> dict:
    """Count validated detection templates from the shipped corpus.

    Only a count and validation state are public. File paths, parser diagnostics and
    template content are deliberately not exposed by this unauthenticated endpoint.
    """
    try:
        stats = vuln_engine.corpus_stats()
    except Exception:  # noqa: BLE001 - marketing facts must degrade safely
        logger.exception("could not load the vulnerability template catalogue")
        return {"total": 0, "validation_errors": 1, "validated": False}
    errors = len(stats.get("problems") or [])
    return {
        "total": int(stats.get("count") or 0),
        "validation_errors": errors,
        "validated": errors == 0,
    }


@router.get("/signup-frameworks")
def signup_frameworks():
    """The frameworks a new customer may pick during onboarding.

    WHY THIS ENDPOINT EXISTS
    The registration wizard needs REAL framework ids. Hardcoding display names in the
    frontend produced exactly the bug that motivated this: a payload containing `soc2` was
    silently dropped because the catalogue calls it `soc2-tsc`. The customer believed they
    had selected SOC 2 and received nothing.

    Public on purpose. It describes the shipped catalogue, contains no customer data, and
    must render before anyone has an account.

    Only CURATED frameworks are returned. A reference-only entry has no controls, so
    offering it at signup would promise an assessment the product cannot score.
    """
    out = []
    for fid in registry.healthy_framework_ids():
        try:
            fw = registry.load_framework(fid)
        except Exception:  # noqa: BLE001 - a bad data file must not break signup
            continue
        controls = getattr(fw, "controls", None)
        if not controls:
            continue  # reference-only: not a selectable assessment scope
        out.append({
            "id": fid,
            "name": getattr(fw, "name", fid),
            "short_name": getattr(fw, "abbreviation", "") or "",
            "category": getattr(fw, "category", "other") or "other",
            "region": getattr(fw, "region", "") or "",
            "jurisdiction": getattr(fw, "jurisdiction", "") or "",
            "control_count": len(controls),
        })

    # Stable order: the five most widely adopted first, then alphabetical. A list that
    # reorders between page loads looks like it changed.
    PRIORITY = ("iso-27001-2022", "soc2-tsc", "gdpr", "pci-dss-4.0", "nist-csf-2.0")
    rank = {fid: i for i, fid in enumerate(PRIORITY)}
    out.sort(key=lambda f: (rank.get(f["id"], len(PRIORITY)), f["name"].lower()))

    # Return the actual default trial entitlement with the catalogue. The wizard used to
    # offer an arbitrary number of checkboxes while registration rejected selections above
    # the Growth trial's four-framework entitlement. That was a server-side safeguard, but a
    # poor buyer experience: the UI let customers choose an impossible scope. Keep this
    # public and derived from the same canonical plan object used by registration/billing.
    from . import billing as billing_router

    default_plan = billing_router.PLANS_BY_ID.get(billing_router.DEFAULT_PLAN_ID) or {}
    selection_limit = max(0, int(default_plan.get("frameworks_included", 0)))
    return {
        "frameworks": out,
        "total": len(out),
        "selection_limit": selection_limit,
        "trial_plan": billing_router.DEFAULT_PLAN_ID,
    }


@router.get("/facts")
def catalogue_facts():
    """Real, aggregate catalogue facts for the public product page.

    Deliberately no tenant scoping: these are properties of the shipped product, identical
    for every visitor, and the page must render them before login.
    """
    frameworks = _framework_counts()
    technical = _check_counts()
    return {
        "frameworks": frameworks,
        "technical_checks": technical,
        "vulnerability_templates": _vulnerability_counts(),
        # Stated in the payload itself so no consumer can present a partial count as
        # complete without contradicting the response it received.
        "notes": {
            "curated_meaning": "A curated framework ships mapped controls and supports "
                               "assessment progress, evidence and readiness scoring.",
            "reference_meaning": "A reference standard ships authoritative metadata and "
                                 "guidance only. It has no readiness score, and none is "
                                 "displayed for it.",
            "no_certification": "This catalogue describes standards. It does not certify "
                                "any organisation against them.",
        },
    }
