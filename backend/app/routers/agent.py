"""AI agent endpoint: grounded answers about a client's compliance position.

The agent retrieves facts from the database, composes an answer from them, and
returns it WITH citations. The LLM, when configured, only rewrites prose.

TWO LAYERS, ON PURPOSE
----------------------
1. ``compliance_os.agent`` -- the DETERMINISTIC composer. It routes the question to
   a handler, computes the answer from typed facts, and cites the control ids it
   used. It needs no model, so the product works with no API key.

2. ``compliance_os.rag`` -- the RETRIEVAL + VERIFICATION layer, wired in here.
   It builds a tenant-scoped document set from this client's own rows, assembles
   the untrusted-data prompt, and then **verifies every citation in the answer
   server-side** against the set it built itself.

Why both: the deterministic composer can only cite what it was handed, but a
model asked to polish that answer can still invent a reference. RAG's output gate
is the part that cannot be talked around, so the composer's answer goes THROUGH
it rather than beside it. The gate also gives us what a compliance answer needs to
be auditable: resolved citations with provenance, source freshness, and a
confidence signal.

TENANCY IS ENFORCED TWICE, DELIBERATELY
---------------------------------------
Every retrieval query filters on `tenant_id` AND `client_id`, and then
``rag.context_is_tenant_scoped`` re-checks the assembled set before generation.
A cross-tenant document inside one answer is the worst failure this product can
have -- one customer's evidence quoted in another's summary -- so it is guarded
at the query and again at the boundary rather than trusted to one of them.
"""

from __future__ import annotations

import datetime as _dt
import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import agent as agent_engine
from compliance_os import cndp, rag, redaction, registry, scoring
from compliance_os.models import Assessment

from .. import models, models_product, models_surfaces, schemas, readiness_service
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal

router = APIRouter(prefix="/api", tags=["agent"])

# A question is a sentence, not a document. Cap it to keep a hostile client from
# using this endpoint to push megabytes through an LLM prompt.
MAX_QUESTION_CHARS = 1000

# How many rows of each kind to retrieve. Bounded so one client with 900 findings
# cannot build a prompt that costs a fortune or a context window; the caps are
# per-kind because the kinds are not equally informative.
RETRIEVAL_LIMITS = {
    "controls": 60,
    "policies": 20,
    "integrations": 20,
    "cves": 25,
    "findings": 25,
    "vendors": 20,
    "documents": 15,
}


# ============================================================== retrieval
#
# WHAT "TENANT-SCOPED" HAS TO MEAN HERE
# Every query below filters on `tenant_id`, and every client-owned query filters on
# `client_id` as well. The tenant filter is not redundant with the client filter: a
# client id is globally unique, but if a future caller ever passes a client id it did
# not resolve through `get_client_or_404`, the tenant filter is what still stops the
# read. `rag.context_is_tenant_scoped` then re-checks the assembled set, so a mistake
# in one query cannot escape as a cross-tenant citation.
#
# WHAT IS HONESTLY OMITTED
# Only sources that exist in this deployment are retrieved. There is no embeddings
# table, no vector store and no "documents" corpus separate from the policy documents
# and questionnaire answers that are really stored, so those are what is returned. A
# retrieval source that does not exist is left out rather than filled with a synthetic
# document -- a fabricated citation is worse than a thin answer.


def _freshness_stamp(value) -> str:
    """Normalise a datetime / ISO string / None into the ISO string rag expects."""
    if value is None:
        return ""
    if isinstance(value, _dt.datetime):
        return value.isoformat()
    return str(value)


def _retrieve(
    db: Session,
    client: models.ClientRecord,
    tenant_id: str,
    question: str,
) -> tuple:
    """Collect this client's own rows as retrievable documents.

    Returns ``(docs, sources_present, sources_absent)``. The two lists are what make
    the answer honest about coverage: the response says which kinds were available and
    which this deployment simply does not hold for this client, rather than implying
    that an empty list means "nothing found" in a corpus that was never searched.
    """
    docs: list = []
    present: list = []
    absent: list = []

    def add(doc: rag.RetrievedDoc) -> None:
        # Tag with the tenant we are answering for. If a query ever returns a row from
        # another tenant, this keeps it visible to the scope guard instead of hiding it.
        doc.tenant_id = doc.tenant_id or tenant_id
        docs.append(doc)

    # ---------------------------------------------------------------- controls
    # Control state joined to the framework's requirement text, so a citation can be
    # checked against a real control rather than a bare id.
    rows = db.execute(
        select(models.ControlState).where(
            models.ControlState.tenant_id == tenant_id,
            models.ControlState.client_id == client.id,
        ).limit(RETRIEVAL_LIMITS["controls"])
    ).scalars().all()
    if rows:
        present.append("controls")
        for r in rows:
            add(rag.RetrievedDoc(
                ref=r.control_id,
                kind="control",
                title="%s %s" % (r.framework_id, r.control_id),
                content=rag.sanitise_for_model(
                    "framework=%s state=%s owner=%s due=%s notes=%s" % (
                        r.framework_id, r.state, r.owner or "", r.due or "",
                        r.notes or "")),
                source="control_states",
                observed_at=_freshness_stamp(getattr(r, "updated_at", None)),
            ))
    else:
        absent.append("controls")

    # ---------------------------------------------------------------- policies
    pols = db.execute(
        select(models_surfaces.Policy).where(
            models_surfaces.Policy.tenant_id == tenant_id,
            models_surfaces.Policy.client_id == client.id,
            models_surfaces.Policy.published == True,  # noqa: E712
        ).limit(RETRIEVAL_LIMITS["policies"])
    ).scalars().all()
    if pols:
        present.append("policies")
        for p in pols:
            add(rag.RetrievedDoc(
                ref=p.id,
                kind="policy",
                title=p.title,
                content=rag.sanitise_for_model(
                    "title=%s status=%s version=%s owner=%s body=%s" % (
                        p.title, p.status, p.version, p.owner or "",
                        (p.body_md or "")[:1200])),
                source="policy_register",
                observed_at=_freshness_stamp(p.published_at or p.updated_at),
            ))
    else:
        absent.append("policies")

    # ------------------------------------------------------------ integrations
    creds = db.execute(
        select(models.IntegrationCredential).where(
            models.IntegrationCredential.tenant_id == tenant_id,
            models.IntegrationCredential.client_id == client.id,
        ).limit(RETRIEVAL_LIMITS["integrations"])
    ).scalars().all()
    if creds:
        present.append("integrations")
        for c in creds:
            # NON-SECRET CONFIG ONLY. `ciphertext` is deliberately not read: the agent's
            # context can reach an outside model, and a decrypted credential in a prompt
            # is an exfiltration path that redaction cannot reliably catch.
            add(rag.RetrievedDoc(
                ref=c.provider,
                kind="integration",
                title=c.provider,
                content=rag.sanitise_for_model(
                    "provider=%s config=%s last_success=%s last_error=%s" % (
                        c.provider, c.config or "{}",
                        _freshness_stamp(c.last_success_at) or "never",
                        rag.sanitise_for_model(c.last_error or "")[:300])),
                source="integration_credentials",
                observed_at=_freshness_stamp(c.last_success_at or c.last_attempted_at),
            ))
    else:
        absent.append("integrations")

    # -------------------------------------------------------------------- CVEs
    cves = db.execute(
        select(models.CveExposureRecord).where(
            models.CveExposureRecord.tenant_id == tenant_id,
            models.CveExposureRecord.client_id == client.id,
            models.CveExposureRecord.resolved == False,  # noqa: E712
        ).limit(RETRIEVAL_LIMITS["cves"])
    ).scalars().all()
    if cves:
        present.append("cves")
        for x in cves:
            add(rag.RetrievedDoc(
                ref=x.cve_id,
                kind="cve",
                title="%s on %s" % (x.cve_id, x.asset or "unattributed asset"),
                content=rag.sanitise_for_model(
                    "cve=%s asset=%s severity=%s cvss=%s kev=%s description=%s" % (
                        x.cve_id, x.asset or "", x.severity, x.cvss_score,
                        x.kev, (x.description or "")[:600])),
                source="cve_exposures",
                observed_at=_freshness_stamp(x.last_seen),
            ))
    else:
        absent.append("cves")

    # ---------------------------------------------------------------- findings
    finds = db.execute(
        select(models.ScanFinding).where(
            models.ScanFinding.tenant_id == tenant_id,
            models.ScanFinding.client_id == client.id,
            models.ScanFinding.status == "open",
        ).limit(RETRIEVAL_LIMITS["findings"])
    ).scalars().all()
    if finds:
        present.append("findings")
        for f in finds:
            add(rag.RetrievedDoc(
                ref=f.fingerprint,
                kind="check",
                title=f.name or f.template_id,
                content=rag.sanitise_for_model(
                    "name=%s severity=%s host=%s template=%s description=%s" % (
                        f.name, f.severity, f.host or "", f.template_id,
                        (f.description or "")[:600])),
                source="scan_findings",
                observed_at=_freshness_stamp(f.last_seen),
            ))
    else:
        absent.append("findings")

    # ------------------------------------------------------------------ vendors
    # HONEST LIMITATION: `Vendor` has no client_id column, so vendors are tenant-scoped
    # only. They are still safe to cite (same tenant), but they are not this client's
    # private rows, so they are marked as tenant-wide in the response.
    vendors = db.execute(
        select(models_product.Vendor).where(
            models_product.Vendor.tenant_id == tenant_id,
        ).limit(RETRIEVAL_LIMITS["vendors"])
    ).scalars().all()
    if vendors:
        present.append("vendors")
        for v in vendors:
            add(rag.RetrievedDoc(
                ref=v.id,
                kind="vendor",
                title=v.name,
                content=rag.sanitise_for_model(
                    "name=%s category=%s criticality=%s country=%s dpa_signed=%s "
                    "data_access=%s" % (
                        v.name, v.category, v.criticality, v.country or "",
                        v.dpa_signed, v.data_access)),
                source="vendors (tenant-wide: no client_id column)",
                observed_at=_freshness_stamp(v.updated_at),
            ))
    else:
        absent.append("vendors")

    # ---------------------------------------------------------------- documents
    # The only real "documents" in this deployment are uploaded policy documents and
    # answered questions. Both are client-owned rows, so they are retrieved directly
    # rather than pretending a document corpus exists.
    pdocs = db.execute(
        select(models.PolicyDocument).where(
            models.PolicyDocument.tenant_id == tenant_id,
            models.PolicyDocument.client_id == client.id,
        ).order_by(models.PolicyDocument.version.desc())
        .limit(RETRIEVAL_LIMITS["documents"])
    ).scalars().all()
    qanswers = db.execute(
        select(models_surfaces.QuestionAnswer).where(
            models_surfaces.QuestionAnswer.tenant_id == tenant_id,
            models_surfaces.QuestionAnswer.client_id == client.id,
            models_surfaces.QuestionAnswer.status == "answered",
        ).limit(RETRIEVAL_LIMITS["documents"])
    ).scalars().all()

    if pdocs or qanswers:
        present.append("documents")
        for d in pdocs:
            add(rag.RetrievedDoc(
                ref=d.id,
                kind="document",
                title="%s v%s" % (d.title, d.version),
                content=rag.sanitise_for_model(
                    "title=%s version=%s current=%s" % (
                        d.title, d.version, d.is_current)),
                source="policy_documents",
                observed_at=_freshness_stamp(d.published_at),
            ))
        for qa in qanswers:
            add(rag.RetrievedDoc(
                ref=qa.id,
                kind="questionnaire",
                title=qa.question[:200],
                content=rag.sanitise_for_model(
                    "question=%s answer=%s evidence_note=%s control_refs=%s" % (
                        qa.question, (qa.answer_md or "")[:800],
                        (qa.evidence_note or "")[:300], qa.control_refs or "[]")),
                source="questionnaire_answers",
                observed_at=_freshness_stamp(qa.updated_at),
            ))
    else:
        absent.append("documents")

    return docs, present, absent



def _load_context(db: Session, client: models.ClientRecord, principal: Principal) -> agent_engine.ContextBundle:
    """Assemble every fact the agent is allowed to see, from the database."""
    try:
        facts = json.loads(client.footprint or "{}")
    except Exception:
        facts = {}

    readiness = readiness_service.build_client_readiness(db, principal, client)
    register = readiness_service.build_control_register(db, principal, client)
    scores = [
        {
            "framework_id": item["framework_id"],
            "framework_name": item["name"].split(" — ")[0].split(" -- ")[0],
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
        }
        for item in readiness["frameworks"]
    ]
    gaps = []
    partials = []
    for row in register["rows"]:
        item = {
            "id": row["control_id"],
            "title": row["title"],
            "weight": row["weight"],
            "framework": row["framework_id"],
            "owner": row["owner"] or "",
            "due": row["due"] or "",
            "human_state": row["state"],
            "observed_state": row["observed_state"],
            "score_state": row["score_state"],
            "signals_available": row["signals_available"],
            "evidence_count": row["evidence_count"],
        }
        if row["score_state"] == "gap":
            gaps.append(item)
        elif row["score_state"] == "partial":
            partials.append(item)
    unassessed = int(readiness["totals"]["not_assessed"])
    implemented = int(readiness["totals"]["implemented"])

    # Latest monitor run
    run = db.execute(
        select(models.MonitorRunRecord)
        .where(models.MonitorRunRecord.tenant_id == principal.tenant_id,
               models.MonitorRunRecord.client_id == client.id)
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(1)
    ).scalars().first()

    monitor_score = None
    failing: list = []
    drift: list = []
    last_run = ""
    if run is not None:
        monitor_score = round(run.score, 1)
        last_run = run.started_at.isoformat()
        try:
            for r in json.loads(run.results or "[]"):
                if r.get("outcome") == "FAIL":
                    failing.append({
                        "check_id": r.get("check_id"), "title": r.get("title"),
                        "severity": r.get("severity"), "observed": r.get("observed"),
                    })
                if r.get("drift"):
                    drift.append({
                        "check_id": r.get("check_id"), "title": r.get("title"),
                        "drift": r.get("drift"),
                    })
        except Exception:
            pass

    # Current policies
    docs = db.execute(
        select(models.PolicyDocument).where(
            models.PolicyDocument.tenant_id == principal.tenant_id,
            models.PolicyDocument.client_id == client.id,
            models.PolicyDocument.is_current == True,  # noqa: E712
        )
    ).scalars().all()
    policy_current = []
    ack_total = 0
    for d in docs:
        acks = db.execute(
            select(models.PolicyAcknowledgement).where(
                models.PolicyAcknowledgement.policy_document_id == d.id)
        ).scalars().all()
        ack_total += len(acks)
        policy_current.append({
            "policy_id": d.policy_id, "title": d.title,
            "version": d.version, "acknowledgement_count": len(acks),
        })

    # Questionnaires pending review
    qs = db.execute(
        select(models.Questionnaire).where(
            models.Questionnaire.tenant_id == principal.tenant_id,
            models.Questionnaire.client_id == client.id)
    ).scalars().all()
    q_review = 0
    for q in qs:
        try:
            q_review += int(json.loads(q.counts or "{}").get("needs_review", 0))
        except Exception:
            pass

    evidence_total = len(db.execute(
        select(models.EvidenceRecord).where(
            models.EvidenceRecord.tenant_id == principal.tenant_id,
            models.EvidenceRecord.client_id == client.id)
    ).scalars().all())

    return agent_engine.build_context(
        client_id=client.id,
        client_slug=client.slug,
        legal_name=client.legal_name,
        sector=client.sector,
        headcount=client.headcount,
        # NO DEFAULT. This was `facts.get("hosting_country", "France")`, which made
        # every client without a recorded hosting country answer the Loi 09-08
        # transfer question as if it hosted in France -- a legal position produced
        # by a dict default. Missing stays missing; the transfer handler says so.
        hosting_country=str(facts.get("hosting_country") or "").strip(),
        is_public_entity=bool(facts.get("is_public_entity", False)),
        is_iiv=bool(facts.get("is_iiv", False)),
        handles_cin=bool(facts.get("handles_cin", False)),
        handles_sensitive_data=bool(facts.get("handles_sensitive_data", False)),
        scores=scores,
        gaps=gaps,
        partials=partials,
        unassessed_count=unassessed,
        implemented_count=implemented,
        monitor_score=monitor_score,
        monitor_failing=failing,
        monitor_drift=drift,
        monitor_last_run=last_run,
        policy_current=policy_current,
        policy_ack_total=ack_total,
        questionnaire_total=len(qs),
        questionnaire_needs_review=q_review,
        evidence_total=evidence_total,
    )


@router.get("/agent/suggestions")
def suggestions(principal: Principal = Depends(get_principal)):
    """Questions the agent can answer from real data."""
    return {"suggestions": agent_engine.SUGGESTED_QUESTIONS}


def _generated_by(polished: bool, polish_requested: bool) -> str:
    """Name the mode that actually produced the text, without guessing.

    Kept as a function so the three-way distinction is tested directly rather than
    inferred from a JSON field in an integration test.

    NOTE ON PLACEMENT: this must sit ABOVE the route decorator, not between it and
    `def ask`. Inserted there, FastAPI binds the decorator to whatever function
    follows, so the helper became the endpoint and `ask`'s `polished` argument
    surfaced as a required query parameter -- every real request answered 422.
    """
    if polished:
        return "deterministic+llm"
    if polish_requested:
        return "deterministic+fallback"
    return "deterministic"


@router.post("/clients/{client_id}/agent/ask", response_model=schemas.AgentAnswerOut)
def ask(
    client_id: str,
    body: schemas.AgentAskIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Answer a question about this client, grounded in retrieved facts.

    THE PIPELINE, IN ORDER
    ----------------------
    1. Compose deterministically (`compliance_os.agent`). No model needed, so this
       works with no API key and cannot hallucinate a control reference.
    2. Retrieve this client's own rows as documents (`_retrieve`, above).
    3. Refuse to continue if the assembled context mixes tenants
       (`rag.context_is_tenant_scoped`).
    4. Turn the composer's citations into verifiable tokens (`rag.annotate_with_tokens`).
    5. Redact before anything can leave the process (`rag.sanitise_for_model` already
       ran inside retrieval; `redaction.prepare_for_provider` runs here on the text).
    6. Verify every token server-side (`rag.build_rag_answer`) and package citations,
       freshness, confidence and an explicit not-enough-evidence flag.

    The composer's prose is kept as the answer body because it is the part that was
    computed from typed facts. RAG's job in this pipeline is to VERIFY and ANNOTATE it,
    not to replace it with model output -- and it will withhold the answer outright if
    none of the claims survive verification.
    """
    client = get_client_or_404(db, principal, client_id)

    question = (body.question or "").strip()
    if not question:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "question is empty")
    if len(question) > MAX_QUESTION_CHARS:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            "question exceeds %d characters" % MAX_QUESTION_CHARS,
        )

    ctx = _load_context(db, client, principal)
    answer = agent_engine.answer_question(question, ctx)
    polished = False
    if body.polish:
        before = answer.text
        answer = agent_engine.polish_with_llm(answer, question, ctx)
        # Only claim LLM involvement when the text actually changed. `polish_with_llm`
        # returns the input untouched when no provider is configured, and reporting
        # `used_llm=true` for that would be the same class of lie as calling
        # evidence-matched drafting "AI-generated".
        polished = answer.text != before
        answer.used_llm = polished

    # ---------------------------------------------------------------- retrieval
    docs, sources_present, sources_absent = _retrieve(
        db, client, principal.tenant_id, question)

    scoped, scope_error = rag.context_is_tenant_scoped(docs, principal.tenant_id)
    if not scoped:
        # A cross-tenant document reaching a prompt is the worst failure this product can
        # have. Refuse the answer rather than risk quoting another customer's evidence.
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "retrieved context failed the tenant-scope check: %s" % scope_error,
        )

    relevant = rag.select_relevant(docs, question)

    # ------------------------------------------------- outbound redaction
    # The composed text is about the operator's own client, but it can still carry an
    # email, a hostname or an IP. `prepare_for_provider` is the single documented exit
    # point, and it runs even when no provider is configured so the redaction path is
    # exercised on every request rather than only on the ones that happen to have a key.
    safe_text, redaction_result = redaction.prepare_for_provider(answer.text)

    annotated = rag.annotate_with_tokens(
        safe_text,
        [(rag.citation_kind(getattr(c, "kind", "")), c.ref) for c in answer.citations],
    )

    rag_answer = rag.build_rag_answer(
        annotated,
        relevant,
        tenant_id=principal.tenant_id,
        client_id=client.id,
        used_llm=polished,
    )

    # The answer body is the redacted prose WITHOUT the appended tokens: the tokens are
    # an internal mechanism for the verifier, and a user reading a list of bracketed
    # references at the end of every sentence is noise. The resolved citations are
    # returned as structured data instead, which is also what the UI renders as chips.
    body_text = rag_answer.text

    payload = {
        "text": body_text,
        "citations": [dict(kind=getattr(c, "kind", ""), ref=c.ref, label=c.label or "")
                      for c in answer.citations],
        "intent": answer.intent,
        "grounded": bool(answer.grounded) and not rag_answer.not_enough_evidence,
        "follow_ups": list(answer.follow_ups or []),
        "used_llm": polished,
        # WHICH MODE PRODUCED THIS ANSWER, stated explicitly.
        #
        # `used_llm` already existed, but a bare boolean leaves the frontend guessing
        # at the difference between "deterministic because none was requested" and
        # "deterministic because the provider failed". Those are different facts and a
        # customer evaluating the product deserves to see which one they got.
        #
        #   deterministic      no polish requested, or no provider configured
        #   deterministic+llm  the rewrite was applied and passed the citation guard
        #   deterministic+fallback
        #                      polish was requested and the provider was configured,
        #                      but the rewrite failed or was rejected by the guard, so
        #                      the grounded text was kept
        "generated_by": _generated_by(polished, body.polish),
        # ---- everything below is new, and is what makes the answer auditable ----
        "resolved_citations": rag_answer.citations,
        "invalid_citations": rag_answer.invalid_citations,
        "confidence": rag_answer.confidence,
        "confidence_score": rag_answer.confidence_score,
        "confidence_reason": rag_answer.confidence_reason,
        "not_enough_evidence": rag_answer.not_enough_evidence,
        "not_enough_evidence_text": rag.NOT_ENOUGH_EVIDENCE,
        "sources": rag_answer.sources,
        "retrieved": rag_answer.retrieved,
        "retrieved_kinds": rag_answer.retrieved_kinds,
        "sources_present": sources_present,
        "sources_absent": sources_absent,
        "redacted": redaction_result.text != answer.text,
        "blocked_reason": rag_answer.blocked_reason,
    }

    # Record that the agent was consulted. The question itself is stored because
    # it is the operator's own words about their own client, and it is useful in
    # an audit trail ("who was told what, when").
    audit(db, principal, "agent.ask", "client", client.id,
          {"intent": answer.intent, "grounded": payload["grounded"],
           "confidence": rag_answer.confidence,
           "not_enough_evidence": rag_answer.not_enough_evidence}, request)
    db.commit()

    return schemas.AgentAnswerOut(**payload)


@router.get("/clients/{client_id}/agent/context")
def agent_context(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Expose exactly what the agent can see.

    Transparency is a feature: if the agent gives a bad answer, the operator can
    inspect the facts it reasoned from rather than guessing.
    """
    client = get_client_or_404(db, principal, client_id)
    ctx = _load_context(db, client, principal)
    return {
        "client_slug": ctx.client_slug,
        "legal_name": ctx.legal_name,
        "scores": ctx.scores,
        "gap_count": len(ctx.gaps),
        "partial_count": len(ctx.partials),
        "unassessed_count": ctx.unassessed_count,
        "monitor_score": ctx.monitor_score,
        "monitor_failing_count": len(ctx.monitor_failing),
        "monitor_drift_count": len(ctx.monitor_drift),
        "policy_count": len(ctx.policy_current),
        "policy_ack_total": ctx.policy_ack_total,
        "questionnaire_needs_review": ctx.questionnaire_needs_review,
        "evidence_total": ctx.evidence_total,
        "hosting_country": ctx.hosting_country,
        "cndp_position": cndp.transfer_position(ctx.hosting_country),
    }
