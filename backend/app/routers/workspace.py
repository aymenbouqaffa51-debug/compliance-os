"""Questionnaires, policy acceptance, drift alerts, and dossier export."""

from __future__ import annotations

import datetime as _dt
import hashlib
import io
import json
import os
import tempfile
import zipfile

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import dossier, export_safety, registry, webhook_delivery
from compliance_os import policies as policy_gen
from compliance_os import questionnaire as qe
from compliance_os.models import Client as CoreClient

from .. import models, reconcile_service, schemas, readiness_service
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_admin, require_write

router = APIRouter(prefix="/api", tags=["workspace"])

# Stated in every acceptance response and echoed in the UI, so nobody can describe this
# product as issuing qualified electronic signatures.
_ACCEPTANCE_LEGAL_NOTE = (
    "This records an authenticated acceptance by the signed-in user, bound to the policy "
    "version and content hash shown at the time. It is not a qualified electronic "
    "signature under eIDAS, Moroccan Loi 53-05, or any equivalent regime."
)

# Upload ceiling. A vendor questionnaire is a spreadsheet, not a disk image;
# anything larger is refused rather than parsed.
MAX_UPLOAD_BYTES = 5 * 1024 * 1024


def _to_core(client: models.ClientRecord) -> CoreClient:
    try:
        facts = json.loads(client.footprint or "{}")
    except Exception:
        facts = {}
    facts.setdefault("slug", client.slug)
    facts.setdefault("legal_name", client.legal_name)
    facts.setdefault("sector", client.sector)
    facts.setdefault("headcount", client.headcount)
    facts.setdefault("rc", client.rc)
    facts.setdefault("ice", client.ice)
    return CoreClient.from_dict(facts)


# Questionnaires
@router.post("/clients/{client_id}/questionnaires/upload", status_code=201)
async def upload_questionnaire(
    client_id: str,
    request: Request,
    file: UploadFile = File(...),
    name: str = Form(""),
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Parse an uploaded questionnaire and draft answers from live control state.

    The uploaded file is parsed then discarded. Only extracted questions and
    drafted answers are persisted -- we do not warehouse a third party's
    document, which would be processing without a basis under Law 09-08.
    """
    client = get_client_or_404(db, principal, client_id)

    raw = await file.read()
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            "file exceeds %d bytes" % MAX_UPLOAD_BYTES,
        )
    if not raw:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "empty file")

    filename = file.filename or "questionnaire.csv"
    ext = os.path.splitext(filename)[1].lower()
    if ext not in (".csv", ".xlsx", ".xlsm", ".txt"):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "unsupported file type %r; upload .csv or .xlsx" % ext,
        )

    with tempfile.TemporaryDirectory(prefix="compliance-q-") as tmp:
        path = os.path.join(tmp, "upload" + ext)
        with open(path, "wb") as f:
            f.write(raw)
        try:
            questions = qe.parse_questionnaire(path)
        except RuntimeError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
        except Exception as exc:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "could not parse the file: %s" % type(exc).__name__,
            )

    if not questions:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "no questions detected; the parser looks for a column named "
            "question / requirement / control / description",
        )

    # Build a throwaway workspace from the DB so the answer engine sees the
    # SAME control states the dashboard shows.
    with tempfile.TemporaryDirectory(prefix="compliance-qws-") as tmp:
        ws = registry.Workspace(tmp)
        ws.init()
        core = _to_core(client)
        ws.create_client(client.legal_name, slug=client.slug, **{
            k: v for k, v in core.data.items()
            if k in {"sector", "headcount", "rc", "ice", "if_number", "address",
                     "contact_name", "contact_email", "export_markets",
                     "handles_sensitive_data", "handles_cin", "is_public_entity",
                     "is_iiv", "hosting_region", "hosting_country"}
        })
        for fid in registry.framework_ids():
            a = ws.load_assessment(client.slug, fid)
            rows = db.execute(
                select(models.ControlState).where(
                    models.ControlState.client_id == client.id,
                    models.ControlState.framework_id == fid,
                )
            ).scalars().all()
            for r in rows:
                row = a.row(r.control_id)
                row.state = r.state
                row.notes = r.notes
            ws.save_assessment(a)

        result = qe.answer_questionnaire(
            ws, client.slug, questions, source_file=filename,
        )

    rec = models.Questionnaire(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        name=name or os.path.splitext(filename)[0],
        source_file=filename,
        total_questions=result.total,
        counts=json.dumps(result.counts()),
        answers=json.dumps([a.to_dict() for a in result.answers]),
        file_sha256=hashlib.sha256(raw).hexdigest(),
        status="drafted",
        created_by=principal.user.email,
    )
    db.add(rec)
    db.flush()
    audit(db, principal, "questionnaire.upload", "questionnaire", rec.id,
          {"questions": result.total, "needs_review": result.counts()["needs_review"]},
          request)
    db.commit()

    return {
        "id": rec.id,
        "name": rec.name,
        "source_file": rec.source_file,
        "total_questions": rec.total_questions,
        "counts": result.counts(),
        "file_sha256": rec.file_sha256,
        "status": rec.status,
        "created_at": rec.created_at.isoformat(),
    }


@router.get("/clients/{client_id}/questionnaires")
def list_questionnaires(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models.Questionnaire)
        .where(models.Questionnaire.client_id == client.id)
        .order_by(models.Questionnaire.created_at.desc())
    ).scalars().all()
    return [
        {
            "id": r.id, "name": r.name, "source_file": r.source_file,
            "total_questions": r.total_questions,
            "counts": json.loads(r.counts or "{}"),
            "status": r.status, "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/clients/{client_id}/questionnaires/{q_id}")
def get_questionnaire(
    client_id: str, q_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.Questionnaire, q_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "questionnaire not found")
    return {
        "id": rec.id, "name": rec.name, "source_file": rec.source_file,
        "total_questions": rec.total_questions,
        "counts": json.loads(rec.counts or "{}"),
        "status": rec.status,
        "file_sha256": rec.file_sha256,
        "created_at": rec.created_at.isoformat(),
        "answers": json.loads(rec.answers or "[]"),
    }


@router.patch("/clients/{client_id}/questionnaires/{q_id}/answers")
def patch_answer(
    client_id: str, q_id: str,
    body: schemas.QuestionnaireAnswerPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Edit one drafted answer. A human edit clears the review flag."""
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.Questionnaire, q_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "questionnaire not found")

    answers = json.loads(rec.answers or "[]")
    idx = next((i for i, a in enumerate(answers) if a.get("row") == body.row), None)
    if idx is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "row %r not found" % body.row)

    answers[idx]["draft"] = body.draft
    if body.confidence:
        answers[idx]["confidence"] = body.confidence
    answers[idx]["review_flag"] = ""
    answers[idx]["review_reason"] = ""
    answers[idx]["edited_by"] = principal.user.email
    answers[idx]["edited_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()

    rec.answers = json.dumps(answers)

    counts = {"high": 0, "medium": 0, "low": 0, "needs_review": 0, "unmatched": 0}
    for a in answers:
        counts[a.get("confidence", "low")] = counts.get(a.get("confidence", "low"), 0) + 1
        if a.get("review_flag"):
            counts["needs_review"] += 1
        if not a.get("matched_controls"):
            counts["unmatched"] += 1
    rec.counts = json.dumps(counts)

    audit(db, principal, "questionnaire.edit", "questionnaire", rec.id,
          {"row": body.row}, request)
    db.commit()
    return {"row": body.row, "counts": counts, "answers": answers}


@router.get("/clients/{client_id}/questionnaires/{q_id}/export")
def export_questionnaire(
    client_id: str, q_id: str, fmt: str = "md",
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Export the finished questionnaire as Markdown or CSV."""
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.Questionnaire, q_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "questionnaire not found")

    answers = json.loads(rec.answers or "[]")
    result = qe.QuestionnaireResult(
        client_slug=client.slug, source_file=rec.source_file,
        total=rec.total_questions, generated_at=rec.created_at.isoformat(),
    )
    for a in answers:
        result.answers.append(qe.Answer(**{
            k: v for k, v in a.items()
            if k in qe.Answer.__dataclass_fields__
        }))

    if fmt == "csv":
        # `to_csv_rows` already neutralises formula-triggering cells; rendering
        # through `export_safety.csv_document` also keeps the quoting rule in one
        # place (sanitise then quote), so the apostrophe survives CSV parsing as
        # part of the same cell rather than becoming a separate one.
        rows = qe.to_csv_rows(result)
        return Response(
            content=export_safety.csv_document(rows),
            media_type="text/csv",
            headers={"Content-Disposition":
                     'attachment; filename="questionnaire-%s.csv"' % rec.id[:8]},
        )

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "q.md")
        qe.write_markdown(result, path, client.legal_name)
        text = open(path, encoding="utf-8").read()
    return Response(
        content=text, media_type="text/markdown",
        headers={"Content-Disposition":
                 'attachment; filename="questionnaire-%s.md"' % rec.id[:8]},
    )


# Policy acceptance
@router.post("/clients/{client_id}/policies/publish", status_code=201)
def publish_policy(
    client_id: str,
    body: schemas.PolicyPublishIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Render a policy from the generator and publish a version."""
    client = get_client_or_404(db, principal, client_id)
    core = _to_core(client)

    try:
        text = policy_gen.render_policy(body.policy_id, core, lang=body.language)
    except KeyError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    meta = next((p for p in policy_gen.list_policies() if p["id"] == body.policy_id), None)
    if meta is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown policy")

    prior = db.execute(
        select(models.PolicyDocument)
        .where(models.PolicyDocument.client_id == client.id,
               models.PolicyDocument.policy_id == body.policy_id)
        .order_by(models.PolicyDocument.version.desc())
        .limit(1)
    ).scalars().first()
    version = (prior.version + 1) if prior else 1

    # Only one current version per policy.
    db.execute(
        select(models.PolicyDocument).where(
            models.PolicyDocument.client_id == client.id,
            models.PolicyDocument.policy_id == body.policy_id,
        )
    )
    for old in db.execute(
        select(models.PolicyDocument).where(
            models.PolicyDocument.client_id == client.id,
            models.PolicyDocument.policy_id == body.policy_id,
            models.PolicyDocument.is_current == True,  # noqa: E712
        )
    ).scalars().all():
        old.is_current = False

    rec = models.PolicyDocument(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        policy_id=body.policy_id,
        title=(meta["title_fr"] if body.language == "fr" else meta["title_en"]),
        version=version,
        language=body.language,
        body=text,
        controls=json.dumps(meta["controls"]),
        content_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        published_by=principal.user.email,
        is_current=True,
        requires_acknowledgement=body.requires_acknowledgement,
    )
    db.add(rec)
    db.flush()
    audit(db, principal, "policy.publish", "policy", rec.id,
          {"policy_id": body.policy_id, "version": version}, request)
    try:
        db.flush()  # make this write visible to the claim queries
        reconcile_service.sync_control_states_from_evidence(client.id, db, principal.tenant_id)
    except Exception as _e:
        pass
    db.commit()

    return {
        "id": rec.id, "policy_id": rec.policy_id, "title": rec.title,
        "version": rec.version, "language": rec.language,
        "content_sha256": rec.content_sha256,
        "published_at": rec.published_at.isoformat(),
    }


@router.get("/clients/{client_id}/policies")
def list_policies(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    docs = db.execute(
        select(models.PolicyDocument)
        .where(models.PolicyDocument.client_id == client.id)
        .order_by(models.PolicyDocument.policy_id, models.PolicyDocument.version.desc())
    ).scalars().all()

    out = []
    for d in docs:
        acks = db.execute(
            select(models.PolicyAcknowledgement)
            .where(models.PolicyAcknowledgement.policy_document_id == d.id)
        ).scalars().all()
        out.append({
            "id": d.id, "policy_id": d.policy_id, "title": d.title,
            "version": d.version, "language": d.language,
            "is_current": d.is_current,
            "requires_acknowledgement": d.requires_acknowledgement,
            "controls": json.loads(d.controls or "[]"),
            "acknowledgement_count": len(acks),
            "published_at": d.published_at.isoformat(),
            "content_sha256": d.content_sha256,
        })
    return out


@router.get("/policies/available")
def available_policies(principal: Principal = Depends(get_principal)):
    return policy_gen.list_policies()


@router.get("/clients/{client_id}/policies/{doc_id}")
def get_policy(
    client_id: str, doc_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    d = db.get(models.PolicyDocument, doc_id)
    if d is None or d.client_id != client.id or d.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "policy not found")
    acks = db.execute(
        select(models.PolicyAcknowledgement)
        .where(models.PolicyAcknowledgement.policy_document_id == d.id)
        .order_by(models.PolicyAcknowledgement.acknowledged_at.desc())
    ).scalars().all()
    return {
        "id": d.id, "policy_id": d.policy_id, "title": d.title,
        "version": d.version, "language": d.language, "body": d.body,
        "controls": json.loads(d.controls or "[]"),
        "content_sha256": d.content_sha256,
        "acknowledgements": [
            {"person_email": a.person_email, "person_name": a.person_name,
             "acknowledged_at": a.acknowledged_at.isoformat(), "method": a.method}
            for a in acks
        ],
    }


@router.post("/clients/{client_id}/policies/{doc_id}/acknowledge", status_code=201)
def acknowledge_policy(
    client_id: str,
    doc_id: str,
    request: Request,
    body: schemas.AcknowledgeIn | None = None,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Record that the AUTHENTICATED user accepted this exact policy version.

    IDENTITY COMES FROM THE SESSION, NEVER FROM THE BODY.
    -----------------------------------------------------
    This endpoint used to accept `person_email` from the request body and store it. Any
    authenticated member could therefore file an acceptance as a colleague without
    controlling that mailbox, and the acceptance rate an auditor read was partly
    fabricated -- which is the one thing a compliance product must never do.

    `principal.user` is resolved by `get_principal` from a verified bearer token, so the
    identity here is the one the session authenticated. The body is still read for
    `method` and `locale` (context, not identity) and is entirely optional.

    WHY `get_principal` AND NOT `require_write`
    -------------------------------------------
    `require_write` would let an administrator file acceptances on behalf of the whole
    company. That is exactly the property this endpoint must NOT have: an acceptance is a
    personal attestation. Any member of the workspace may accept a policy assigned to
    them, and that includes the `employee` role -- which `require_write` would refuse.
    Workspace visibility is still enforced below by `get_client_or_404`, so a member of
    another workspace cannot accept anything here.

    WHAT THE RESPONSE PROMISES, AND WHAT IT DOES NOT
    ------------------------------------------------
    It returns the recorded acceptance and explicitly states that this is an authenticated
    acceptance record, not a qualified electronic signature. The UI repeats that. An
    acceptance click is evidence; calling it a signature under Loi 53-05 / eIDAS would be
    a legal claim the product cannot support.
    """
    client = get_client_or_404(db, principal, client_id)
    d = db.get(models.PolicyDocument, doc_id)
    # Tenant AND client are both checked: a document id from another workspace must be a
    # 404 here, not a cross-tenant write.
    if d is None or d.client_id != client.id or d.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "policy not found")

    if not d.requires_acknowledgement:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "this policy version does not require acknowledgement",
        )

    user = principal.user

    # One acceptance per (document, authenticated user). Returning the FIRST record --
    # rather than inserting a second row -- means the timestamp is "when this person first
    # accepted" and a retry cannot re-date the evidence.
    existing = db.execute(
        select(models.PolicyAcknowledgement).where(
            models.PolicyAcknowledgement.policy_document_id == d.id,
            models.PolicyAcknowledgement.user_id == user.id,
        )
    ).scalars().first()
    if existing:
        return {
            "already_accepted": True,
            "acknowledged_at": existing.acknowledged_at.isoformat(),
            "accepted_version": existing.accepted_version,
            "content_sha256": existing.content_sha256,
            "user_id": existing.user_id,
            "hash_matches_current": existing.content_sha256 == (d.content_sha256 or ""),
            "legal_note": _ACCEPTANCE_LEGAL_NOTE,
        }

    ip = request.client.host if request.client else ""
    rec = models.PolicyAcknowledgement(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        policy_document_id=d.id,
        user_id=user.id,
        # Denormalised for reporting. NEVER used for authorisation.
        person_email=(user.email or "").lower(),
        person_name="",
        ip=ip,
        method=(body.method if body else "web")[:30] or "web",
        accepted_version=d.version,
        content_sha256=d.content_sha256 or "",
        user_agent=(request.headers.get("user-agent") or "")[:400],
        locale=((body.locale if body else "") or "")[:8],
        acceptance_event="policy_accept",
    )
    db.add(rec)
    audit(db, principal, "policy.accept", "policy", d.id,
          {
              "user_id": user.id,
              "accepted_version": d.version,
              "content_sha256": d.content_sha256,
              # The event is recorded with the identity the SERVER resolved, so the audit
              # trail cannot claim a different person accepted than the session proved.
              "acceptance_event": "policy_accept",
          },
          request)
    try:
        db.flush()  # make this write visible to the claim queries
        reconcile_service.sync_control_states_from_evidence(client.id, db, principal.tenant_id)
    except Exception as _e:
        import logging
        logging.getLogger(__name__).warning("reconcile after policy acceptance: %s", _e)
    db.commit()
    db.refresh(rec)
    return {
        "already_accepted": False,
        "acknowledged_at": rec.acknowledged_at.isoformat(),
        "accepted_version": rec.accepted_version,
        "content_sha256": rec.content_sha256,
        "user_id": rec.user_id,
        "hash_matches_current": rec.content_sha256 == (d.content_sha256 or ""),
        "legal_note": _ACCEPTANCE_LEGAL_NOTE,
    }


@router.get("/clients/{client_id}/policies/{doc_id}/acceptance")
def policy_acceptance(
    client_id: str, doc_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Acceptance rate for one policy version.

    `expected` is the client headcount where recorded. Without a roster we
    cannot compute a true rate, so it is reported as None rather than guessed.
    """
    client = get_client_or_404(db, principal, client_id)
    d = db.get(models.PolicyDocument, doc_id)
    if d is None or d.client_id != client.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "policy not found")
    acks = db.execute(
        select(models.PolicyAcknowledgement)
        .where(models.PolicyAcknowledgement.policy_document_id == d.id)
    ).scalars().all()

    expected = None
    digits = "".join(c for c in (client.headcount or "") if c.isdigit())
    if digits:
        expected = int(digits)

    return {
        "policy_id": d.policy_id, "version": d.version,
        "acknowledged": len(acks),
        "expected": expected,
        "rate": (len(acks) / expected) if expected else None,
        "people": [
            {"person_email": a.person_email, "person_name": a.person_name,
             "acknowledged_at": a.acknowledged_at.isoformat()}
            for a in acks
        ],
    }


# Drift alert channels
@router.post("/clients/{client_id}/drift-alerts", status_code=201)
def add_drift_channel(
    client_id: str,
    body: schemas.DriftChannelIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    if body.channel not in ("webhook", "slack", "email"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "channel must be webhook, slack or email")
    if body.channel in ("webhook", "slack"):
        # A drift alert carries control names and client identity, so https is required --
        # but a prefix check was never enough. The worker used to POST this URL with
        # urllib.request.urlopen, which resolves DNS again and follows redirects, making
        # any stored target a server-side request forgery primitive against the compose
        # network and the metadata endpoint. Validation now happens here so the operator
        # gets an immediate error, AND again at send time (which is what actually
        # protects a request issued days later).
        try:
            # resolve=False: no DNS at save time. The check that protects the request
            # is the one made when the request is issued (worker -> deliver), because
            # that is the address actually dialled. Resolving here would refuse a valid
            # target on a transient resolver blip and break air-gapped deployments,
            # while preventing nothing: a name is free to resolve differently later.
            webhook_delivery.validate_webhook_url(body.target, resolve=False)
        except webhook_delivery.WebhookRejected as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
    if body.channel == "email" and "@" not in body.target:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid email target")

    rec = models.DriftAlertChannel(
        tenant_id=principal.tenant_id, client_id=client.id,
        channel=body.channel, target=body.target,
        min_severity=body.min_severity, enabled=True,
    )
    db.add(rec)
    audit(db, principal, "drift_channel.add", "client", client.id,
          {"channel": body.channel}, request)
    db.commit()
    return {"id": rec.id, "channel": rec.channel, "min_severity": rec.min_severity}


@router.get("/clients/{client_id}/drift-alerts")
def list_drift_channels(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models.DriftAlertChannel)
        .where(models.DriftAlertChannel.client_id == client.id)
    ).scalars().all()
    # Target is returned masked: it may embed a webhook secret path.
    out = []
    for r in rows:
        t = r.target
        masked = t if r.channel == "email" else (t[:32] + "..." if len(t) > 35 else t)
        out.append({"id": r.id, "channel": r.channel, "target_masked": masked,
                    "min_severity": r.min_severity, "enabled": r.enabled})
    return out


@router.delete("/clients/{client_id}/drift-alerts/{channel_id}", status_code=204)
def delete_drift_channel(
    client_id: str, channel_id: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.DriftAlertChannel, channel_id)
    if rec is None or rec.client_id != client.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "channel not found")
    db.delete(rec)
    audit(db, principal, "drift_channel.delete", "client", client.id, {}, request)
    db.commit()
    return None


# Audit dossier export
@router.get("/clients/{client_id}/audit-dossier")
def export_dossier(
    client_id: str,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """One-click audit dossier ZIP.

    Read-only for every role, including external_auditor: an auditor preparing
    their own working papers is a normal, expected action.
    """
    client = get_client_or_404(db, principal, client_id)
    core = _to_core(client)
    readiness = readiness_service.build_client_readiness(db, principal, client)
    register = readiness_service.build_control_register(db, principal, client)

    scores_payload = [
        {
            "framework_id": item["framework_id"],
            "framework_name": item["name"],
            "pct": item["score_pct"] if item["score_available"] else None,
            "score_available": item["score_available"],
            "verdict": item["verdict"],
            "applicable": item["applicable"],
            "assessed": item["assessed"],
            "gaps": item["gap"],
            "partials": item["partial"],
            "unassessed": item["not_assessed"],
            "excluded": item["not_applicable"],
            "score_basis": "weighted_controls_v1",
            "score_numerator_weight": item["score_numerator_weight"],
            "score_denominator_weight": item["score_denominator_weight"],
            "assessment_coverage_pct": item["assessment_coverage_pct"],
            "evidence_count": item["evidence_count"],
            "automated_overrides": item["automated_overrides"],
            "assessment_conflicts": item["assessment_conflicts"],
            "signals_available": item["signals_available"],
            "gap_list": [
                {
                    "id": row["control_id"], "title": row["title"],
                    "weight": row["weight"], "owner": row["owner"],
                    "due": row["due"],
                }
                for row in register["rows"]
                if row["framework_id"] == item["framework_id"]
                and row["score_state"] == "gap"
            ],
        }
        for item in readiness["frameworks"]
    ]
    control_rows = [
        {
            "id": row["control_id"], "framework": row["framework_id"],
            "title": row["title"], "state": row["score_state"],
            "score_state": row["score_state"], "human_state": row["state"],
            "observed_state": row["observed_state"],
            "human_assessed": row["human_assessed"],
            "signed_off_by": row["signed_off_by"],
            "signed_off_at": row["signed_off_at"],
            "assessment_notes": row["notes"],
            "signals_available": row["signals_available"],
            "severity": row["severity"], "source": row["source"],
            "source_ref": row["source_ref"], "signals_count": row["signals_count"],
            "weight": row["weight"], "owner": row["owner"], "due": row["due"],
            "evidence_count": row["evidence_count"],
            "applies": row["applies"], "applicability_reason": row["reason"],
        }
        for row in register["rows"]
    ]

    evidence_rows = [
        {"id": e.id, "control_id": e.control_id, "framework": e.framework_id,
         "kind": e.kind, "sha256": e.sha256,
         "collected_at": e.collected_at.isoformat() if e.collected_at else "",
         "summary": e.summary}
        for e in db.execute(
            select(models.EvidenceRecord)
            .where(models.EvidenceRecord.tenant_id == principal.tenant_id,
                   models.EvidenceRecord.client_id == client.id)
        ).scalars().all()
    ]

    runs = db.execute(
        select(models.MonitorRunRecord)
        .where(models.MonitorRunRecord.tenant_id == principal.tenant_id,
               models.MonitorRunRecord.client_id == client.id)
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(30)
    ).scalars().all()
    monitor_payload = [
        {"fingerprint": r.fingerprint, "score": r.score,
         "previous_fingerprint": r.previous_fingerprint,
         "counts": json.loads(r.counts or "{}"),
         "sources": json.loads(r.sources or "[]"),
         "started_at": r.started_at.isoformat(),
         "drift": [
             {"check_id": x.get("check_id"), "drift": x.get("drift"),
              "severity": x.get("severity")}
             for x in json.loads(r.results or "[]") if x.get("drift")
         ]}
        for r in runs
    ]

    observations = {}
    if runs:
        latest = runs[0]
        try:
            for res in json.loads(latest.results or "[]"):
                if res.get("outcome") in ("PASS", "FAIL"):
                    observations.setdefault(res.get("source", "unknown"), {})[
                        res.get("check_id")] = {
                            "outcome": res.get("outcome"),
                            "observed": res.get("observed"),
                        }
        except Exception:
            observations = {}

    policy_rows = []
    for d in db.execute(
        select(models.PolicyDocument).where(
            models.PolicyDocument.tenant_id == principal.tenant_id,
            models.PolicyDocument.client_id == client.id)
    ).scalars().all():
        for ack in db.execute(
            select(models.PolicyAcknowledgement).where(
                models.PolicyAcknowledgement.policy_document_id == d.id)
        ).scalars().all():
            policy_rows.append({
                "policy_id": d.policy_id, "title": d.title, "version": d.version,
                "person_email": ack.person_email, "person_name": ack.person_name,
                "acknowledged_at": ack.acknowledged_at.isoformat(),
            })

    data = dossier.build_dossier_bytes(
        client=core,
        scores=scores_payload,
        control_rows=control_rows,
        evidence_rows=evidence_rows,
        observations=observations,
        monitor_runs=monitor_payload,
        policy_acceptance=policy_rows,
    )
    # Second gate on the read side: re-validate every member name of the archive
    # we are about to hand an auditor. `dossier` already validates on write; this
    # makes the endpoint fail loudly if a future writer path bypasses it.
    with zipfile.ZipFile(io.BytesIO(data)) as _zf:
        export_safety.validate_archive_members(_zf.namelist())

    audit(db, principal, "dossier.export", "client", client.id,
          {"bytes": len(data)}, request)
    db.commit()

    stamp = _dt.date.today().isoformat()
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition":
                 'attachment; filename="%s-audit-dossier-%s.zip"' % (client.slug, stamp)},
    )
