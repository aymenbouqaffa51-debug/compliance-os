"""A technical signal is evidence, not human control sign-off."""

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
from app import models  # noqa: E402
from app import db as _db  # noqa: E402
from app import reconcile_service  # noqa: E402
from compliance_os import registry  # noqa: E402
from compliance_os import reconcile as R  # noqa: E402


def _register(client: TestClient, email: str):
    response = client.post("/api/auth/register", json={
        "tenant_name": "Score Sign-off Test",
        "email": email,
        "password": "averylongpassword123",
    })
    assert response.status_code == 201, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def _workspace(client: TestClient, headers: dict, frameworks=None):
    created = client.post("/api/clients", headers=headers, json={"legal_name": "Sign-off Test SARL"})
    assert created.status_code == 201, created.text
    client_id = created.json()["id"]
    selected = frameworks or ["iso-27001-2022"]
    scoped = client.put(
        f"/api/clients/{client_id}/framework-selection",
        headers=headers, json={"framework_ids": selected},
    )
    assert scoped.status_code == 200, scoped.text
    return client_id


def test_automated_state_is_visible_but_does_not_earn_control_score():
    with TestClient(app) as client:
        headers = _register(client, "signal-not-signoff@kratossec.ma")
        client_id = _workspace(client, headers)
        control = registry.load_framework("iso-27001-2022").controls[0]
        with _db.SessionLocal() as db:
            tenant_id = db.query(models.ClientRecord).filter_by(id=client_id).one().tenant_id
            db.add(models.ControlState(
                tenant_id=tenant_id, client_id=client_id,
                framework_id="iso-27001-2022", control_id=control.id,
                state="implemented", notes="Automated integration reported pass",
                signed_off_by="",
            ))
            db.commit()

        rows = client.get(f"/api/clients/{client_id}/controls?framework_id=iso-27001-2022", headers=headers)
        assert rows.status_code == 200, rows.text
        item = next(row for row in rows.json() if row["control_id"] == control.id)
        assert item["state"] == "not_assessed"
        # A legacy combined `state` is not a live observation. Only claims from
        # the collector can populate observed_state.
        assert item["observed_state"] == "not_assessed"
        assert item["human_assessed"] is False
        assert item["score_state"] == "not_assessed"

        readiness = client.get(f"/api/clients/{client_id}/readiness", headers=headers)
        scores = client.get(f"/api/clients/{client_id}/score", headers=headers)
        assert readiness.status_code == scores.status_code == 200
        body = readiness.json()
        score = scores.json()[0]
        assert body["score_available"] is False
        assert body["totals"]["not_assessed"] == body["denominator"]
        assert body["automated_observations"] == 0
        assert body["automated_signal_count"] == 0
        assert body["observed_totals"]["implemented"] == 0
        assert score["score_available"] is False
        assert score["automated_observations"] == 0

        # Only a human write through the control-assessment API can give the
        # observation credit in the compliance score.
        signed = client.put(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{control.id}",
            headers=headers, json={"state": "implemented", "notes": "Reviewed and verified by control owner."},
        )
        assert signed.status_code == 200, signed.text
        assert signed.json()["human_assessed"] is True
        updated = client.get(f"/api/clients/{client_id}/score", headers=headers).json()[0]
        assert updated["score_available"] is True
        assert updated["implemented"] == 1
        assert updated["human_signed_off"] == 1
        assert abs(updated["pct"] - (100 * updated["score_numerator_weight"] / updated["score_denominator_weight"])) < 0.11
        assert abs(sum(updated["weight_by_state"].values()) - updated["scope_total_weight"]) < 0.001
        readiness_framework = next(
            item for item in client.get(f"/api/clients/{client_id}/readiness", headers=headers).json()["frameworks"]
            if item["framework_id"] == "iso-27001-2022"
        )
        assert updated["pct"] == readiness_framework["score_pct"]
        assert updated["score_numerator_weight"] == readiness_framework["score_numerator_weight"]
        assert updated["scope_controls"] == readiness_framework["total"]


def test_evidence_upload_requires_a_valid_framework_control_pair_and_scoped_target():
    with TestClient(app) as client:
        headers = _register(client, "evidence-scope-validation@kratossec.ma")
        client_id = _workspace(client, headers)
        control = registry.load_framework("iso-27001-2022").controls[0]
        file = {"file": ("policy.txt", b"approved policy", "text/plain")}

        incomplete = client.post(
            f"/api/clients/{client_id}/evidence/upload", headers=headers,
            data={"framework_id": "iso-27001-2022"}, files=file,
        )
        assert incomplete.status_code == 422, incomplete.text

        out_of_scope = client.post(
            f"/api/clients/{client_id}/evidence/upload", headers=headers,
            data={"framework_id": "soc2", "control_id": "CC1.1"},
            files={"file": ("policy.txt", b"approved policy", "text/plain")},
        )
        assert out_of_scope.status_code == 404, out_of_scope.text

        invalid_control = client.post(
            f"/api/clients/{client_id}/evidence/upload", headers=headers,
            data={"framework_id": "iso-27001-2022", "control_id": "not-a-real-control"},
            files={"file": ("policy.txt", b"approved policy", "text/plain")},
        )
        assert invalid_control.status_code == 404, invalid_control.text

        linked = client.post(
            f"/api/clients/{client_id}/evidence/upload", headers=headers,
            data={"framework_id": "iso-27001-2022", "control_id": control.id, "kind": "policy"},
            files={"file": ("policy.txt", b"approved policy", "text/plain")},
        )
        assert linked.status_code == 201, linked.text
        assert linked.json()["framework_id"] == "iso-27001-2022"
        assert linked.json()["control_id"] == control.id

        listed = client.get(f"/api/clients/{client_id}/evidence", headers=headers)
        assert listed.status_code == 200, listed.text
        assert listed.json()[0]["framework_id"] == "iso-27001-2022"
        readiness = client.get(f"/api/clients/{client_id}/readiness", headers=headers).json()
        assert readiness["evidence_count"] == 1
        updated = client.put(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{control.id}",
            headers=headers, json={"state": "partial", "notes": "Evidence reviewed"},
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["evidence_count"] == 1
        assert readiness["evidence_with_files"] == 1


def test_evidence_version_numbers_are_scoped_to_framework_and_control():
    with TestClient(app) as client:
        headers = _register(client, "evidence-version-scope@kratossec.ma")
        client_id = _workspace(client, headers, ["iso-27001-2022", "loi-09-08"])
        first = registry.load_framework("iso-27001-2022").controls[0]
        second = registry.load_framework("loi-09-08").controls[0]

        def upload(fid: str, control_id: str):
            return client.post(
                f"/api/clients/{client_id}/evidence/upload", headers=headers,
                data={"framework_id": fid, "control_id": control_id, "kind": "policy"},
                files={"file": ("same-name.txt", b"revision", "text/plain")},
            )

        a1 = upload("iso-27001-2022", first.id)
        a2 = upload("iso-27001-2022", first.id)
        b1 = upload("loi-09-08", second.id)
        assert a1.status_code == a2.status_code == b1.status_code == 201
        assert [a1.json()["version"], a2.json()["version"], b1.json()["version"]] == [1, 2, 1]


def test_draft_verdict_and_legacy_signoff_without_timestamp_do_not_score():
    with TestClient(app) as client:
        headers = _register(client, "draft-verdict@kratossec.ma")
        client_id = _workspace(client, headers)
        control = registry.load_framework("iso-27001-2022").controls[0]

        draft = client.patch(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{control.id}",
            headers=headers,
            json={"state": "implemented", "notes": "Draft review", "signed_off": False},
        )
        assert draft.status_code == 200, draft.text
        assert draft.json()["human_assessed"] is False
        assert draft.json()["state"] == "not_assessed"
        assert draft.json()["observed_state"] == "not_assessed"
        summary = client.get(f"/api/clients/{client_id}/readiness", headers=headers).json()
        assert summary["score_available"] is False

        # Legacy actor-only values are not a timestamped sign-off and therefore
        # remain visible as an observation but cannot silently earn score credit.
        with _db.SessionLocal() as db:
            tenant_id = db.query(models.ClientRecord).filter_by(id=client_id).one().tenant_id
            legacy = db.query(models.ControlState).filter_by(
                tenant_id=tenant_id, client_id=client_id,
                framework_id="iso-27001-2022", control_id=control.id,
            ).one()
            legacy.state = "implemented"
            legacy.notes = "Old record"
            legacy.signed_off_by = "old-reviewer@kratossec.ma"
            legacy.signed_off_at = None
            db.commit()
        refreshed = client.get(
            f"/api/clients/{client_id}/controls?framework_id=iso-27001-2022", headers=headers
        ).json()
        item = next(row for row in refreshed if row["control_id"] == control.id)
        assert item["state"] == "not_assessed"
        assert item["human_assessed"] is False
        assert item["observed_state"] == "not_assessed"


def test_fact_inapplicable_control_cannot_be_manually_marked_implemented():
    with TestClient(app) as client:
        headers = _register(client, "inapplicable-control@kratossec.ma")
        client_id = _workspace(client, headers, ["23-nycrr-500"])
        fw = registry.load_framework("23-nycrr-500")
        # The first NYDFS programme control applies only to finance/fintech or
        # public entities; this default client does not satisfy that condition.
        conditional = next(control for control in fw.controls if control.id == "NY500-02")
        denied = client.put(
            f"/api/clients/{client_id}/frameworks/23-nycrr-500/controls/{conditional.id}",
            headers=headers,
            json={"state": "implemented", "notes": "Cannot override applicability"},
        )
        assert denied.status_code == 409, denied.text
        rows = client.get(
            f"/api/clients/{client_id}/controls?framework_id=23-nycrr-500", headers=headers
        )
        assert rows.status_code == 200, rows.text
        item = next(row for row in rows.json() if row["control_id"] == conditional.id)
        assert item["state"] == "not_applicable"
        assert item["applies"] is False


def test_critical_observation_vetoes_score_but_preserves_human_assessment_and_rationale(monkeypatch):
    with TestClient(app) as client:
        headers = _register(client, "critical-veto@kratossec.ma")
        client_id = _workspace(client, headers)
        framework_id = "iso-27001-2022"
        control_id = "A.5.15"
        signed = client.put(
            f"/api/clients/{client_id}/frameworks/{framework_id}/controls/{control_id}",
            headers=headers,
            json={"state": "implemented", "notes": "Reviewed by the control owner; access review evidence attached."},
        )
        assert signed.status_code == 200, signed.text
        assert signed.json()["state"] == "implemented"
        assert signed.json()["human_assessed"] is True

        signal = R.EvidenceClaim(
            framework_id, control_id, "offensive", "open", "critical", "gap",
            "verified IDOR finding", "FINDING-V14-CRIT-001",
        )
        monkeypatch.setattr(
            reconcile_service, "gather_claims",
            lambda *args, **kwargs: {(framework_id, control_id): [signal]},
        )

        rows = client.get(f"/api/clients/{client_id}/controls?framework_id={framework_id}", headers=headers)
        assert rows.status_code == 200, rows.text
        item = next(row for row in rows.json() if row["control_id"] == control_id)
        assert item["state"] == "implemented"  # immutable human assessment
        assert item["observed_state"] == "gap"  # independent live observation
        assert item["score_state"] == "gap"  # score veto, not a rewritten human assessment
        assert item["human_assessed"] is True
        assert "control owner" in item["notes"]

        readiness = client.get(f"/api/clients/{client_id}/readiness", headers=headers)
        scores = client.get(f"/api/clients/{client_id}/score", headers=headers)
        assert readiness.status_code == scores.status_code == 200
        summary = readiness.json()
        framework_score = scores.json()[0]
        assert summary["human_signed_off"] == 1
        assert summary["automated_overrides"] == 1
        assert summary["totals"]["gap"] == 1
        assert summary["totals"]["implemented"] == 0
        assert summary["observed_totals"]["gap"] == 1
        assert framework_score["automated_overrides"] == 1
        assert framework_score["gaps"] == 1

        # Reconciliation may update technical diagnostics in `state`/`notes`,
        # but never rewrites the signer's assessment or rationale.
        reconciled = client.post(f"/api/clients/{client_id}/reconcile", headers=headers)
        assert reconciled.status_code == 200, reconciled.text
        refreshed = client.get(f"/api/clients/{client_id}/controls?framework_id={framework_id}", headers=headers)
        current = next(row for row in refreshed.json() if row["control_id"] == control_id)
        assert current["state"] == "implemented"
        assert current["observed_state"] == "gap"
        assert "control owner" in current["notes"]

        # A signal-store failure must not make the last known critical override
        # disappear or improve the headline score.
        monkeypatch.setattr(
            reconcile_service, "gather_claims",
            lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("collector unavailable")),
        )
        degraded = client.get(f"/api/clients/{client_id}/readiness", headers=headers)
        assert degraded.status_code == 200, degraded.text
        assert degraded.json()["signals_available"] is False
        assert degraded.json()["totals"]["gap"] == 1
        assert degraded.json()["score_numerator_weight"] == 0


def test_legacy_signed_row_is_not_promoted_without_separated_human_state():
    with TestClient(app) as client:
        headers = _register(client, "legacy-signed-row@kratossec.ma")
        client_id = _workspace(client, headers)
        control = registry.load_framework("iso-27001-2022").controls[0]
        import datetime as _dt
        with _db.SessionLocal() as db:
            tenant_id = db.query(models.ClientRecord).filter_by(id=client_id).one().tenant_id
            db.add(models.ControlState(
                tenant_id=tenant_id, client_id=client_id,
                framework_id="iso-27001-2022", control_id=control.id,
                state="implemented", notes="Legacy combined notes",
                signed_off_by="legacy-reviewer@kratossec.ma",
                signed_off_at=_dt.datetime.now(_dt.timezone.utc),
                assessment_state=None,
            ))
            db.commit()
        rows = client.get(
            f"/api/clients/{client_id}/controls?framework_id=iso-27001-2022", headers=headers
        )
        assert rows.status_code == 200, rows.text
        item = next(row for row in rows.json() if row["control_id"] == control.id)
        assert item["state"] == "not_assessed"
        assert item["score_state"] == "not_assessed"
        assert item["human_assessed"] is False
        assert item["signed_off_by"] == ""
        assert item["signed_off_at"] is None
        assert item["notes"] == ""


def test_human_not_applicable_exclusion_does_not_understate_review_queue():
    with TestClient(app) as client:
        headers = _register(client, "human-na-queue@kratossec.ma")
        client_id = _workspace(client, headers)
        control = registry.load_framework("iso-27001-2022").controls[0]
        before = client.get(f"/api/clients/{client_id}/readiness", headers=headers).json()
        signed_na = client.put(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{control.id}",
            headers=headers,
            json={"state": "not_applicable", "notes": "This control is outside the documented service boundary."},
        )
        assert signed_na.status_code == 200, signed_na.text
        after = client.get(f"/api/clients/{client_id}/readiness", headers=headers).json()
        assert after["human_signed_off"] == 1
        assert after["denominator"] == before["denominator"] - 1
        assert after["awaiting_human_review"] == after["denominator"]
        assert after["totals"]["not_applicable"] == before["totals"]["not_applicable"] + 1
