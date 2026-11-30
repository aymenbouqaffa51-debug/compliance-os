"""2f: audit binder export as a ZIP of branded PDFs plus a SHA-256 manifest.

WHY A SYNTHESISED BINDER RATHER THAN A DUMP OF STORED FILES
An auditor receiving 300 loose evidence files has to reconstruct the story themselves. The binder
assembles the three documents that answer the questions actually asked -- what is in place, what
was tested, and what is in this pack -- and hashes the whole set so integrity survives email.
"""

from __future__ import annotations

import datetime as _dt

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, pdf_report, readiness_service
from ..db import get_db
from ..deps import Principal, get_client_or_404, get_principal, workspace_role

router = APIRouter(prefix="/api", tags=["audit-binder"])




def _json_list(raw) -> list:
    """Parse a JSON list column, tolerating empty/legacy values."""
    import json

    try:
        val = json.loads(raw or "[]")
    except Exception:  # noqa: BLE001
        return []
    return val if isinstance(val, list) else []


def _first_json(raw) -> str:
    """First element of a JSON list as a string, or empty."""
    items = _json_list(raw)
    return str(items[0]) if items else ""


def _utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


@router.get("/clients/{client_id}/audit-binder.zip")
def audit_binder_zip(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Build and return the audit binder ZIP.

    Scoping goes through `get_client_or_404`, so a cross-tenant request is a 404 before any
    document is assembled -- a binder must never be built from another tenant's rows even
    transiently.
    """
    client = get_client_or_404(db, principal, client_id)
    if workspace_role(db, principal, client.id) == "employee":
        from fastapi import HTTPException, status
        raise HTTPException(status.HTTP_403_FORBIDDEN, "audit binders require an auditor or workspace manager role")

    # Framework totals and control rows come from the same projection as the live
    # Controls page. Never score the legacy combined `state` column in an export.
    readiness = readiness_service.build_client_readiness(db, principal, client)
    register = readiness_service.build_control_register(db, principal, client)["rows"]
    frameworks = [
        {
            "framework": item["name"],
            "id": item["framework_id"],
            "implemented": item["implemented"],
            "partial": item["partial"],
            "gap": item["gap"],
            "not_assessed": item["not_assessed"],
            "excluded": item["not_applicable"],
            "total": item["total"],
            "assessed": item["assessed"],
            "score_available": item["score_available"],
            "readiness_pct": item["score_pct"] if item["score_available"] else None,
            "score_numerator_weight": item["score_numerator_weight"],
            "score_denominator_weight": item["score_denominator_weight"],
            "evidence_count": item["evidence_count"],
            "automated_overrides": item["automated_overrides"],
        }
        for item in readiness["frameworks"]
    ]

    # Include gap/partial/unassessed rows as control attention. Human assessments,
    # scanner observations and scored states remain separate in the export.
    gaps = [
        {
            "control": row["control_id"],
            "framework": row["framework_id"],
            "state": row["score_state"],
            "human_state": row["state"],
            "observed_state": row["observed_state"],
            "severity": row["severity"],
            "owner": row["owner"],
            "due": row["due"],
            "evidence_count": row["evidence_count"],
        }
        for row in register
        if row["score_state"] in ("gap", "partial", "not_assessed")
    ]

    # ---- findings: BOTH registers, because they answer different questions.
    #
    # `scan_findings` is the automated Ka3kou3 register (deduplicated by fingerprint).
    # `offensive_findings` is the human-verified register (a tester wrote it up).
    # An auditor expects the verified set; a client wants the automated set too. Reporting
    # only one would either omit the manual work or present machine output as verified.
    findings: list = []

    for sf in db.execute(
        select(models.ScanFinding).where(
            models.ScanFinding.tenant_id == principal.tenant_id,
            models.ScanFinding.client_id == client.id,
        )
    ).scalars().all():
        # False positives are EXCLUDED by their status: the register keeps them for the audit
        # trail, but a report that counts them overstates the risk.
        if (sf.status or "").lower() in ("false_positive", "remediated", "fixed"):
            continue
        findings.append({
            "title": sf.name or sf.template_id,
            "severity": sf.severity,
            "cvss": sf.cvss_score if sf.cvss_score is not None else "",
            "cwe": _first_json(sf.cwe_ids),
            "endpoint": sf.matched_at or sf.host,
            "remediation": "",
            "controls": [],
        })

    for of in db.execute(
        select(models.OffensiveFindingRecord).where(
            models.OffensiveFindingRecord.tenant_id == principal.tenant_id,
            models.OffensiveFindingRecord.client_id == client.id,
        )
    ).scalars().all():
        if (of.status or "").lower() in ("false_positive", "remediated", "fixed"):
            continue
        findings.append({
            "title": of.title,
            "severity": of.severity,
            "cvss": of.cvss_score if of.cvss_score is not None else "",
            "cwe": _first_json(of.cwe_ids),
            "endpoint": of.endpoint or of.asset,
            "remediation": of.remediation,
            # Recorded mappings, with their status preserved so `suggested` never prints as
            # if a human confirmed it.
            "controls": _json_list(of.controls),
        })

    generated = _utc()
    client_name = client.legal_name or client.slug

    grc = pdf_report.grc_report(client_name, frameworks, gaps, generated_at=generated)
    assessment = pdf_report.assessment_report(
        client_name,
        {
            "name": "Recorded findings",
            # `authorization_confirmed` is reported AS RECORDED. If it was never confirmed the
            # PDF says NOT CONFIRMED -- a report must not imply authorization it cannot show.
            "authorization_confirmed": bool(getattr(client, "authorization_confirmed", False)),
            "authorization_confirmed_at": getattr(client, "authorization_confirmed_at", "") or "",
            "confirmed_by": getattr(client, "confirmed_by_user_id", "") or "",
            "scope": "", "methodology": "OWASP WSTG (detection-only)",
        },
        findings,
        generated_at=generated,
    )

    files = [("01-compliance-gap-report.pdf", grc), ("02-technical-assessment-report.pdf", assessment)]
    # The cover is built AFTER the manifest exists so it can print the hash, then the manifest
    # is recomputed over the final set including the cover.
    cover = pdf_report.binder_cover(
        client_name,
        [(n, "pdf", "") for n, _ in files] + [("03-binder-cover.pdf", "cover", "")],
        generated_at=generated,
    )
    files.append(("03-binder-cover.pdf", cover))

    zip_bytes, manifest_hash = pdf_report.build_zip(files)

    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="audit-binder-%s.zip"'
            % (client.slug or client_id),
            # Exposed so a client can verify without unzipping: the same value is printed on
            # the cover page.
            "X-Manifest-SHA256": manifest_hash,
        },
    )
