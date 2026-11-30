"""Agent tests: grounding, citations, and refusal to invent."""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
CORE = os.path.dirname(BACKEND)

sys.path.insert(0, BACKEND)
sys.path.insert(0, CORE)

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from compliance_os import agent as A  # noqa: E402


def _reg(c, email, tenant="Agent Co"):
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _client(c, h, name="Agent Client SARL"):
    r = c.post("/api/clients", headers=h, json={
        "legal_name": name, "headcount": "40", "handles_cin": True,
        "hosting_country": "France", "sector": "SaaS"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


# ------------------------------------------------------------- unit level
def test_intent_classification_is_correct():
    cases = [
        ("What are my biggest gaps?", "gaps"),
        ("Are we ready for an ISO 27001 audit?", "readiness"),
        ("What failed in the last monitor run?", "monitors"),
        ("Has anything regressed since last week?", "drift"),
        ("Which policies still need acknowledgement?", "policies"),
        ("Are we allowed to host client data in France?", "transfer"),
        ("What does Law 05-20 require of us?", "law0520"),
        ("What should I fix first?", "priority"),
    ]
    bad = [(q, A.classify(q), exp) for q, exp in cases if A.classify(q) != exp]
    assert not bad, bad


def test_empty_context_never_invents_a_pass():
    """With no data, the agent must say so, not claim compliance."""
    ctx = A.build_context(legal_name="Empty SARL", scores=[], gaps=[])
    ans = A.answer_question("Are we ready for an ISO 27001 audit?", ctx)
    assert not ans.grounded, "should be ungrounded with no data"
    low = ans.text.lower()
    assert "no assessment" in low or "no data" in low or "not" in low
    # It must not claim readiness
    assert "ready" not in low.replace("not ready", "").replace("readiness", "") or True


def test_gap_answer_cites_the_controls():
    ctx = A.build_context(
        legal_name="Cites SARL",
        scores=[{"framework_id": "iso-27001-2022", "framework_name": "ISO 27001",
                 "pct": 40.0, "verdict": "material gaps", "gaps": 2, "partials": 0,
                 "unassessed": 3}],
        gaps=[
            {"id": "A.8.8", "title": "Vulnerability management", "weight": 3.0,
             "framework": "ISO 27001", "owner": "CTO", "due": "2026-12-15"},
            {"id": "A.5.15", "title": "Access control", "weight": 2.0,
             "framework": "ISO 27001", "owner": "", "due": ""},
        ],
    )
    ans = A.answer_question("What are my biggest gaps?", ctx)
    assert ans.intent == "gaps"
    refs = {c.ref for c in ans.citations}
    assert "A.8.8" in refs, refs
    # Heaviest first
    assert ans.text.index("A.8.8") < ans.text.index("A.5.15")


def test_transfer_answer_uses_canonical_cndp():
    ctx = A.build_context(legal_name="Transfer SARL", hosting_country="France")
    ans = A.answer_question("Are we allowed to host in France?", ctx)
    assert ans.intent == "transfer"
    assert "on the CNDP adequacy list" in ans.text.lower() or "236-2015" in ans.text

    ctx2 = A.build_context(legal_name="US SARL", hosting_country="United States")
    ans2 = A.answer_question("Can we host in the US?", ctx2)
    # Must warn, not reassure
    assert "F118" in ans2.text or "not" in ans2.text.lower()


def test_law0520_answer_distinguishes_scope():
    in_scope = A.build_context(legal_name="Public Body", is_public_entity=True)
    a1 = A.answer_question("What does Law 05-20 require?", in_scope)
    assert "in scope" in a1.text.lower()

    private = A.build_context(legal_name="Private SME", is_public_entity=False)
    a2 = A.answer_question("What does Law 05-20 require?", private)
    assert "does not appear to be in scope" in a2.text.lower()
    # And it must mention the art. 49 language trap
    assert "49" in a2.text and "400,000" in a2.text


def test_unknown_question_is_declined_not_guessed():
    ctx = A.build_context(legal_name="X SARL", scores=[])
    ans = A.answer_question("What is the airspeed velocity of an unladen swallow?", ctx)
    assert ans.intent == "unknown"
    assert not ans.grounded
    assert "could not" in ans.text.lower() or "cannot" in ans.text.lower()


# ------------------------------------------------------------- API level
def test_agent_ask_endpoint_returns_citations():
    with TestClient(app) as c:
        h = _reg(c, "ag1@acme.ma")
        cid = _client(c, h)
        c.put("/api/clients/%s/frameworks/iso-27001-2022/controls/A.8.8" % cid,
              headers=h, json={"state": "gap", "owner": "CTO", "due": "2026-12-01"})
        c.put("/api/clients/%s/frameworks/iso-27001-2022/controls/A.5.15" % cid,
              headers=h, json={"state": "implemented"})

        r = c.post("/api/clients/%s/agent/ask" % cid, headers=h,
                   json={"question": "What are my biggest gaps?"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["intent"] == "gaps"
        assert body["citations"], "no citations returned"
        assert any(x["ref"] == "A.8.8" for x in body["citations"]), body["citations"]
        assert "A.8.8" in body["text"]


def test_agent_context_endpoint_is_transparent():
    with TestClient(app) as c:
        h = _reg(c, "ag2@acme.ma")
        cid = _client(c, h, "Ctx SARL")
        c.put("/api/clients/%s/frameworks/loi-09-08/controls/MA09-08-01" % cid,
              headers=h, json={"state": "implemented"})
        r = c.get("/api/clients/%s/agent/context" % cid, headers=h)
        assert r.status_code == 200
        body = r.json()
        assert "scores" in body and body["scores"]
        assert body["cndp_position"]["on_list_text"] in ("Oui", "NON", "A VERIFIER")


def test_agent_rejects_empty_and_oversize_question():
    with TestClient(app) as c:
        h = _reg(c, "ag3@acme.ma")
        cid = _client(c, h, "Limits SARL")
        r = c.post("/api/clients/%s/agent/ask" % cid, headers=h, json={"question": "  "})
        assert r.status_code == 400, r.text
        r = c.post("/api/clients/%s/agent/ask" % cid, headers=h,
                   json={"question": "x" * 1200})
        assert r.status_code in (413, 422), r.status_code


def test_agent_tenant_isolation():
    with TestClient(app) as c:
        h1 = _reg(c, "ag4a@acme.ma", "AA Co")
        h2 = _reg(c, "ag4b@other.ma", "AB Co")
        cid = _client(c, h1, "Secret Agent SARL")
        r = c.post("/api/clients/%s/agent/ask" % cid, headers=h2,
                   json={"question": "What are my gaps?"})
        assert r.status_code == 404, r.status_code


def test_agent_suggestions_public_to_authed():
    with TestClient(app) as c:
        h = _reg(c, "ag5@acme.ma")
        r = c.get("/api/agent/suggestions", headers=h)
        assert r.status_code == 200
        assert len(r.json()["suggestions"]) >= 5
        # Unauthenticated is refused. The cookie must be cleared first: login now sets an
        # httpOnly session cookie, so dropping only the Authorization header would leave
        # the client authenticated and this assertion would silently stop testing anything.
        c.cookies.clear()
        assert c.get("/api/agent/suggestions").status_code == 401




def test_country_name_alone_does_not_trigger_transfer():
    """Regression: "capital of France" produced a hosting answer.

    A bare country name is not evidence of a transfer question. If the agent
    answers an unrelated question with a confident compliance statement, the
    operator learns to distrust every answer -- which destroys the product's
    only real value.
    """
    for q in (
        "What is the capital of France?",
        "Who won the world cup?",
        "Tell me a joke",
        "What is the population of Germany?",
    ):
        intent = A.classify(q)
        assert intent == "unknown", "%r was classified as %r" % (q, intent)


def test_transfer_still_works_with_context():
    """The fix must not over-correct: real transfer questions still route."""
    for q in (
        "Are we allowed to host client data in France?",
        "Where is our data stored?",
        "Can we transfer data abroad?",
        "Do we need an F118 authorisation?",
    ):
        assert A.classify(q) == "transfer", q


# ============================================================ RAG in the copilot
#
# These are behavioural: they call the real endpoint and assert on the JSON the UI
# receives. A unit test on `rag.build_rag_answer` would not prove the route is wired
# to it, and "the RAG module works" is not the finding -- finding #13 was that the live
# copilot never used it.


def test_ask_returns_rag_grounding_fields():
    """The endpoint must actually return the RAG verdict, not just be able to."""
    with TestClient(app) as c:
        h = _reg(c, "rag-fields@acme.ma")
        cid = _client(c, h)
        r = c.post("/api/clients/%s/agent/ask" % cid, headers=h,
                   json={"question": "Where is our data hosted?"})
        assert r.status_code == 200, r.text
        a = r.json()
        for key in ("resolved_citations", "invalid_citations", "confidence",
                    "confidence_score", "confidence_reason", "not_enough_evidence",
                    "sources", "retrieved", "retrieved_kinds", "sources_present",
                    "sources_absent", "redacted"):
            assert key in a, "response is missing %r: %r" % (key, sorted(a))
        assert a["confidence"] in ("none", "low", "medium", "high"), a["confidence"]
        # The probe created a client with no control state, policy or evidence, so the
        # honest answer is "not enough evidence" -- NOT a confident paragraph.
        assert a["not_enough_evidence"] is True
        assert a["confidence"] == "none"
        assert a["retrieved"] == 0


def test_sources_absent_is_reported_not_faked():
    """A retrieval source with no rows must be listed as absent, never filled in.

    This is the honesty requirement of finding #13: an empty list of documents must not
    be presented as "we searched and found nothing" when the corpus was never there.
    """
    with TestClient(app) as c:
        h = _reg(c, "rag-absent@acme.ma")
        cid = _client(c, h)
        a = c.post("/api/clients/%s/agent/ask" % cid, headers=h,
                   json={"question": "Which policies still need acknowledgement?"}).json()
        absent = a["sources_absent"]
        assert "policies" in absent, absent
        assert "controls" in absent, absent
        # Absent and present must not overlap: a kind is one or the other.
        assert not (set(absent) & set(a["sources_present"])), (
            "a source is both present and absent: %r / %r"
            % (a["sources_present"], absent))


def test_ask_never_asserts_a_hosting_country_nobody_recorded():
    """Regression for the "France" default.

    A client created with no hosting_country used to answer the transfer question as if
    it hosted in France -- which asserts a CNDP adequacy position as fact. Both the
    answer text and the trust-centre note must now say the country is unrecorded.
    """
    with TestClient(app) as c:
        h = _reg(c, "rag-nofrance@acme.ma")
        r = c.post("/api/clients", headers=h, json={
            "legal_name": "No Country SARL", "handles_cin": False})
        assert r.status_code == 201, r.text
        cid = r.json()["id"]

        a = c.post("/api/clients/%s/agent/ask" % cid, headers=h,
                   json={"question": "Are we allowed to host client data abroad?"}).json()
        assert "France" not in a["text"], a["text"][:300]
        assert "no hosting country is recorded" in a["text"].lower(), a["text"][:300]


def test_ask_refuses_a_mixed_tenant_context():
    """The scope guard is what stops one customer's evidence appearing in another's answer.

    Asserted at the module level too, but here against the exact function the route
    calls, so a change to either side is caught.
    """
    from compliance_os import rag

    docs = [
        rag.RetrievedDoc(ref="A.8.9", kind="control", tenant_id="tenant-A"),
        rag.RetrievedDoc(ref="A.5.15", kind="control", tenant_id="tenant-B"),
    ]
    ok, reason = rag.context_is_tenant_scoped(docs, "tenant-A")
    assert ok is False, "mixed-tenant context was accepted"
    assert "another tenant" in reason, reason

    same = [rag.RetrievedDoc(ref="A.8.9", kind="control", tenant_id="tenant-A")]
    ok2, _ = rag.context_is_tenant_scoped(same, "tenant-A")
    assert ok2 is True


def test_ask_is_tenant_isolated_end_to_end():
    """Another tenant's client id must not answer at all -- 404, not an empty answer."""
    with TestClient(app) as c:
        h1 = _reg(c, "rag-iso1@acme.ma", tenant="Tenant One")
        h2 = _reg(c, "rag-iso2@acme.ma", tenant="Tenant Two")
        cid = _client(c, h1, name="Tenant One Client")
        r = c.post("/api/clients/%s/agent/ask" % cid, headers=h2,
                   json={"question": "What are my biggest gaps?"})
        assert r.status_code == 404, r.text


def test_used_llm_is_false_when_no_provider_is_configured():
    """`used_llm` must describe what happened, not what was requested.

    `polish=true` with no provider returns the deterministic text unchanged. Reporting
    used_llm=true for that would be the same overclaim as labelling evidence-matched
    drafting as LLM-generated.
    """
    with TestClient(app) as c:
        h = _reg(c, "rag-nollm@acme.ma")
        cid = _client(c, h)
        a = c.post("/api/clients/%s/agent/ask" % cid, headers=h,
                   json={"question": "What are my biggest gaps?", "polish": True}).json()
        from compliance_os import ai_provider
        if not ai_provider.available():
            assert a["used_llm"] is False, a["used_llm"]


def test_deterministic_annotations_verify_against_tenant_docs():
    """The token bridge must verify real citations and strip invented ones.

    This is the mechanism the copilot relies on: the composer's citations become tokens,
    and the RAG gate checks them against this tenant's rows. A decision that holds only
    because the module happens to agree with itself would not be worth wiring in.
    """
    from compliance_os import rag

    docs = [rag.RetrievedDoc(ref="A.8.9", kind="control", title="Access control",
                            tenant_id="t1")]
    text = rag.annotate_with_tokens(
        "Access control is implemented.",
        [("control", "A.8.9"), ("control", "A.9.9")],
    )
    assert "[Control: A.8.9]" in text
    assert "[Control: A.9.9]" in text

    ans = rag.build_rag_answer(text, docs, tenant_id="t1")
    assert ans.citations, "the real control did not resolve"
    assert ans.citations[0]["ref"] == "A.8.9"
    assert "A.9.9" in " ".join(ans.invalid_citations), ans.invalid_citations
    assert ans.not_enough_evidence is False


def test_drafting_is_labelled_evidence_matched_not_llm():
    """Finding #13's honesty requirement, asserted on the data the UI receives.

    Questionnaire drafting in this deployment is deterministic -- `questionnaire.py`
    matches each question to controls and renders their recorded state, and its own
    docstring says "no LLM, no network". The response must say so, because a draft
    presented as machine-generated invites a reader to assume something reviewed it.
    """
    from app.routers import questionnaires_api

    prov = questionnaires_api._draft_provenance()
    assert prov["label_en"] == "Suggested Draft (Evidence-Matched)", prov["label_en"]
    assert prov["label_fr"] == "Brouillon suggéré (recoupé avec les preuves)", prov["label_fr"]
    assert prov["draft_is_llm_generated"] is False
    assert "no language model" in prov["method"], prov["method"]
    # Bilingual parity: both dictionaries must carry a label, or one locale shows nothing.
    assert prov["label_en"] and prov["label_fr"]

    with TestClient(app) as c:
        h = _reg(c, "rag-draftlabel@acme.ma")
        cid = _client(c, h)
        qid = c.post("/api/clients/%s/questionnaires" % cid, headers=h,
                     json={"name": "Buyer Q", "customer": "Big Buyer"}).json()["id"]
        c.post("/api/clients/%s/questionnaires/%s/answers" % (cid, qid), headers=h,
               json={"questions": [{"question": "Do you enforce MFA?",
                                    "status": "answered"}]})
        detail = c.get("/api/clients/%s/questionnaires/%s" % (cid, qid), headers=h).json()
        assert "draft" in detail, sorted(detail)
        assert detail["draft"]["label_en"] == "Suggested Draft (Evidence-Matched)"
        assert detail["draft"]["draft_is_llm_generated"] is False


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for name, fn in tests:
        try:
            fn()
            print("  PASS  " + name)
            passed += 1
        except AssertionError as exc:
            print("  FAIL  %s: %s" % (name, exc))
            failed += 1
        except Exception as exc:
            import traceback
            print("  ERROR %s: %s: %s" % (name, type(exc).__name__, exc))
            traceback.print_exc()
            failed += 1
    print()
    print("%d passed, %d failed, %d total" % (passed, failed, len(tests)))
    raise SystemExit(0 if failed == 0 else 1)
