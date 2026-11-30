from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / "frontend/components/billing/BankTransferBilling.tsx"
ROUTER = ROOT / "backend/app/routers/billing.py"


def test_b2b_billing_ui_keeps_transfer_as_primary_and_payment_truthful():
    source = COMPONENT.read_text(encoding="utf-8")
    assert "Bank transfer first" in source
    assert "Virement prioritaire" in source
    assert "any Moroccan bank that offers domestic transfers" in source
    assert "not currently supported as a direct Stripe merchant country" in source
    assert "No online charge is taken" in source
    assert "any Moroccan bank that offers domestic transfers" in source
    assert "not currently supported as a direct Stripe merchant country" in source
    assert "A submitted receipt is not proof that funds have cleared" in source
    assert "Cards accepted" not in source
    assert "BrandMark" not in source


def test_billing_ui_covers_invoice_states_and_recovery_actions():
    source = COMPONENT.read_text(encoding="utf-8")
    for state in ("issued_pending_transfer", "proof_submitted", "paid_verified", "rejected_proof", "overdue", "cancelled"):
        assert state in source
    assert "Reason for rejection" in source
    assert "Submit receipt" in source
    assert "Download PDF" in source
    assert "paid=true" in source


def test_bank_details_readiness_uses_the_invoice_issuance_requirements():
    source = ROUTER.read_text(encoding="utf-8")
    block = source.split('@router.get("/billing/bank-details")', 1)[1].split('@router.post("/billing/invoices/{invoice_id}/cancel")', 1)[0]
    for field in ("COMPANY_NAME", "COMPANY_ICE", "COMPANY_RC", "COMPANY_IF", "COMPANY_ADDRESS", "COMPANY_BANK_NAME", "COMPANY_RIB", "COMPANY_SWIFT"):
        assert field in block
    assert r"\d{24}" in block
