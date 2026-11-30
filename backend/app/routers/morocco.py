"""Morocco Loi 09-08 readiness projection.

This is an evidence-backed view over the existing curated framework and the canonical
readiness service. It deliberately does not turn a control score into a legal opinion,
CNDP filing status or certification.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from compliance_os import registry
from .. import readiness_service
from ..db import get_db
from ..deps import Principal, get_client_or_404, get_principal

router = APIRouter(prefix="/api/morocco", tags=["morocco-regulatory-readiness"])
FRAMEWORK_ID = "loi-09-08"


def _articles(ref: str) -> list[str]:
    """Expand all cited article numbers, including comma lists and ranges.

    The curated catalogue uses references such as ``art. 12, 19, 20`` and
    ``art. 23(2)-(4), 25``. Subsection numbers in parentheses are not articles.
    """
    text = (ref or "").lower().replace("article", "art.")
    found: list[str] = []
    for segment_match in re.finditer(r"art\.?\s*([^;]+)", text):
        segment = re.sub(r"\(\d+\)(?:\s*[-–]\s*\(\d+\))?", "", segment_match.group(1))
        for match in re.finditer(r"(?<![a-z0-9])(\d+)(?:\s*[-–]\s*(\d+))?", segment):
            first = int(match.group(1))
            last = int(match.group(2) or first)
            if 0 < last - first <= 20:
                found.extend(str(number) for number in range(first, last + 1))
            else:
                found.append(str(first))
    return list(dict.fromkeys(found))


@router.get("/assessment/{client_id}")
def morocco_assessment(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    client = get_client_or_404(db, principal, client_id)
    scope = readiness_service.build_client_readiness(db, principal, client)
    selected = any(item.get("framework_id") == FRAMEWORK_ID for item in scope.get("frameworks", []))
    framework = registry.load_framework(FRAMEWORK_ID)
    if not selected:
        return {
            "client_id": client.id,
            "framework_id": FRAMEWORK_ID,
            "framework_selected": False,
            "score_available": False,
            "articles": [],
            "control_count": len(framework.controls),
            "message": "Select Loi 09-08 in this workspace's framework scope to calculate its readiness.",
            "disclaimer": "Operational readiness support only; not legal advice, a CNDP decision or certification.",
        }

    projection = readiness_service.build_control_register(
        db, principal, client, framework_ids=[FRAMEWORK_ID]
    )
    rows = projection.get("rows", [])
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        article_refs = _articles(str(row.get("ref") or "")) or ["unmapped"]
        for article in article_refs:
            grouped[article].append(row)

    articles: list[dict[str, Any]] = []
    for article in sorted(grouped, key=lambda v: (v == "unmapped", int(v) if v.isdigit() else 10_000)):
        controls = grouped[article]
        denominator = 0.0
        earned = 0.0
        assessed_weight = 0.0
        evidence_count = 0
        for control in controls:
            state = str(control.get("score_state") or "not_assessed")
            weight = max(0.0, float(control.get("weight") or 0.0))
            if state == "not_applicable":
                continue
            denominator += weight
            if state == "implemented":
                earned += weight
                assessed_weight += weight
            elif state == "partial":
                earned += weight * 0.5
                assessed_weight += weight
            elif state == "gap":
                assessed_weight += weight
            evidence_count += int(control.get("evidence_count") or 0)
        articles.append({
            "article": article,
            "label": "Unmapped references" if article == "unmapped" else f"Article {article}",
            "score_pct": round(100.0 * earned / denominator, 1) if assessed_weight > 0 and denominator > 0 else None,
            "score_available": assessed_weight > 0 and denominator > 0,
            "assessment_coverage_pct": round(100.0 * assessed_weight / denominator, 1) if denominator > 0 else None,
            "applicable_weight": round(denominator, 3),
            "assessed_weight": round(assessed_weight, 3),
            "evidence_count": evidence_count,
            "control_count": len(controls),
            "controls": [{
                "id": row.get("control_id"),
                "title": row.get("title"),
                "reference": row.get("ref"),
                "human_state": row.get("state"),
                "observed_state": row.get("observed_state"),
                "score_state": row.get("score_state"),
                "human_assessed": bool(row.get("human_assessed")),
                "signals_available": bool(row.get("signals_available")),
                "evidence_count": int(row.get("evidence_count") or 0),
                "owner": row.get("owner") or None,
                "due": row.get("due") or None,
                "objective": row.get("objective") or "",
            } for row in controls],
        })

    # Controls may reference more than one legal article. Article cards intentionally
    # show each mapping, but the overall framework score must count each control once.
    applicable_weight = 0.0
    assessed_weight = 0.0
    total_earned = 0.0
    for control in rows:
        state = str(control.get("score_state") or "not_assessed")
        weight = max(0.0, float(control.get("weight") or 0.0))
        if state == "not_applicable":
            continue
        applicable_weight += weight
        if state == "implemented":
            total_earned += weight
            assessed_weight += weight
        elif state == "partial":
            total_earned += weight * 0.5
            assessed_weight += weight
        elif state == "gap":
            assessed_weight += weight
    # The overall view is only available after at least one applicable control has
    # a real human or automated state. Unassessed weight remains in the denominator.
    score_available = assessed_weight > 0 and applicable_weight > 0
    return {
        "client_id": client.id,
        "framework_id": FRAMEWORK_ID,
        "framework_name": framework.name,
        "framework_selected": True,
        "calculated_at": scope.get("calculated_at"),
        "score_pct": round(100.0 * total_earned / applicable_weight, 1) if score_available else None,
        "score_available": score_available,
        "assessment_coverage_pct": round(100.0 * assessed_weight / applicable_weight, 1) if applicable_weight else None,
        "signals_available": bool(projection.get("signals_available")),
        "articles": articles,
        "control_count": len(rows),
        "evidence_count": sum(int(row.get("evidence_count") or 0) for row in rows),
        "scope": scope.get("scope"),
        "disclaimer": "Operational readiness support only; not legal advice, a CNDP decision or certification. Article mapping and applicability require review by qualified Moroccan counsel.",
    }
