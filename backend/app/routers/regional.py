"""Regional market capability and Morocco CNDP transfer-assessment endpoints.

These endpoints expose transparent catalogue information. The transfer endpoint is a
workflow aid based on the CNDP's published 236-2015 adequacy list and official Law
09-08 process pages; it never decides that a transfer is lawful or grants an approval.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator

from compliance_os import cndp, mena
from ..deps import Principal, get_principal

router = APIRouter(prefix="/api/regional", tags=["regional-market"])


class MoroccoTransferAssessmentIn(BaseModel):
    recipient_country: str = Field(min_length=2, max_length=80)
    processing_notice_or_authorisation_reference: str = Field(default="", max_length=160)
    transfer_mechanism: Literal[
        "adequate_destination", "express_consent", "contractual_clauses",
        "binding_corporate_rules", "statutory_exception", "cndp_authorisation",
        "unknown",
    ] = "unknown"
    evidence_reference: str = Field(default="", max_length=160)
    reviewer_notes: str = Field(default="", max_length=2000)

    @field_validator("recipient_country")
    @classmethod
    def normalise_country(cls, value: str) -> str:
        value = " ".join(value.strip().split())
        if not value:
            raise ValueError("recipient_country is required")
        return value


@router.get("/markets")
def list_regional_markets(
    country_code: str = "",
    _principal: Principal = Depends(get_principal),
):
    """Return supported sales/locale profile metadata and coverage maturity labels."""
    if country_code:
        profile = mena.country_profile(country_code)
        if profile is None:
            raise HTTPException(404, "market profile not found")
        return profile
    return {
        "catalog_version": mena.CATALOG_VERSION,
        "markets": mena.market_catalog(),
        "coverage_note": (
            "Only Morocco has source-linked regulatory workflow foundations in this release. "
            "Other country records are market profiles, not verified legal mappings."
        ),
    }


@router.get("/integrations")
def list_regional_integrations(_principal: Principal = Depends(get_principal)):
    """Return native versus planned/contract-gated connector maturity."""
    return mena.integration_catalog()


@router.post("/morocco/transfer-assessment")
def assess_morocco_transfer(
    body: MoroccoTransferAssessmentIn,
    _principal: Principal = Depends(get_principal),
):
    """Build a review checklist for a personal-data transfer from Morocco.

    `on_adequacy_list` is only a country-list observation. The controller must still
    assess the actual processing, recipient, purpose, safeguards and applicable filing.
    """
    position = cndp.transfer_position(body.recipient_country)
    actions = [
        "Confirm the controller/processor roles, purpose, data categories, recipients and retention.",
        "Confirm the underlying processing has the required CNDP declaration or authorisation.",
        "Obtain documented legal review of the selected transfer basis and safeguards.",
    ]
    if not position["known"]:
        actions.append("Verify the destination's status against the current CNDP deliberation before relying on it.")
    elif not position["on_list"]:
        actions.append("Have counsel assess the applicable Law 09-08 Article 44 basis and the CNDP F-118 transfer process.")
    if body.transfer_mechanism == "unknown":
        actions.append("Select and document the transfer mechanism; do not initiate the transfer based on this assessment alone.")
    if not body.processing_notice_or_authorisation_reference:
        actions.append("Record the CNDP receipt/authorisation reference before closing this review.")
    if not body.evidence_reference:
        actions.append("Attach the contract, safeguards, consent or CNDP record supporting the selected transfer basis.")

    return {
        "jurisdiction": "MA",
        "recipient_country": body.recipient_country,
        "adequacy_list": {
            "deliberation": "CNDP 236-2015",
            "known": position["known"],
            "listed": position["on_list"],
            "status": "listed" if position["on_list"] else ("not_listed" if position["known"] else "unverified"),
        },
        "processing_notice_or_authorisation_reference": body.processing_notice_or_authorisation_reference or None,
        "transfer_mechanism": body.transfer_mechanism,
        "evidence_reference": body.evidence_reference or None,
        "reviewer_notes": body.reviewer_notes,
        "legal_review_required": True,
        "transfer_approved": False,
        "suggested_actions": actions,
        "official_sources": [
            "https://www.cndp.ma/procedures-de-notification-process/",
            "https://www.cndp.ma/transfert-de-donnees-a-letranger/",
            "https://www.cndp.ma/wp-content/uploads/2023/11/Loi-09-08-Fr.pdf",
        ],
        "disclaimer": (
            "Workflow assistance only; not legal advice, a CNDP decision or transfer approval. "
            "A listed destination does not remove other obligations. A non-listed destination "
            "requires a case-specific assessment under Law 09-08, including Article 44 where applicable."
        ),
    }
