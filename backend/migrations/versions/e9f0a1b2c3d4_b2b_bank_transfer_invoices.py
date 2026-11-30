"""First-class B2B bank transfer invoices and payment proof lifecycle.

Revision ID: e9f0a1b2c3d4
Revises: d2e3f4a5b6c7
"""
from alembic import op
import sqlalchemy as sa
revision = "e9f0a1b2c3d4"
down_revision = "d2e3f4a5b6c7"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("invoice_number_counters",
        sa.Column("year", sa.Integer(), primary_key=True),
        sa.Column("last_number", sa.Integer(), nullable=False, server_default="0"))
    op.create_table("billing_invoices",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("invoice_number", sa.String(32), nullable=False, unique=True),
        sa.Column("tenant_id", sa.String(32), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("requested_by_user_id", sa.String(32), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("plan_id", sa.String(40), nullable=False), sa.Column("interval", sa.String(12), nullable=False),
        sa.Column("payment_method", sa.String(24), nullable=False, server_default="bank_transfer"),
        sa.Column("currency", sa.String(3), nullable=False, server_default="MAD"),
        sa.Column("subtotal_minor", sa.Integer(), nullable=False), sa.Column("tax_rate_bps", sa.Integer(), nullable=False, server_default="2000"),
        sa.Column("tax_minor", sa.Integer(), nullable=False), sa.Column("total_minor", sa.Integer(), nullable=False),
        sa.Column("client_legal_name", sa.String(200), nullable=False), sa.Column("client_ice", sa.String(32), nullable=False, server_default=""),
        sa.Column("client_rc", sa.String(64), nullable=False, server_default=""), sa.Column("client_if", sa.String(64), nullable=False, server_default=""),
        sa.Column("client_address", sa.Text(), nullable=False, server_default=""), sa.Column("billing_email", sa.String(320), nullable=False),
        sa.Column("issuer_name", sa.String(200), nullable=False, server_default=""),
        sa.Column("issuer_ice", sa.String(32), nullable=False, server_default=""),
        sa.Column("issuer_rc", sa.String(64), nullable=False, server_default=""),
        sa.Column("issuer_if", sa.String(64), nullable=False, server_default=""),
        sa.Column("issuer_address", sa.Text(), nullable=False, server_default=""),
        sa.Column("issuer_rib", sa.String(64), nullable=False, server_default=""),
        sa.Column("issuer_iban", sa.String(64), nullable=False, server_default=""),
        sa.Column("issuer_swift", sa.String(32), nullable=False, server_default=""),
        sa.Column("issuer_bank_name", sa.String(120), nullable=False, server_default=""),
        sa.Column("status", sa.String(32), nullable=False, server_default="issued_pending_transfer"),
        sa.Column("transfer_reference", sa.String(120), nullable=False, server_default=""), sa.Column("transfer_date", sa.String(10), nullable=False, server_default=""),
        sa.Column("proof_storage_key", sa.Text(), nullable=False, server_default=""), sa.Column("proof_sha256", sa.String(64), nullable=False, server_default=""),
        sa.Column("proof_content_type", sa.String(80), nullable=False, server_default=""), sa.Column("proof_size", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rejection_reason", sa.Text(), nullable=False, server_default=""), sa.Column("verified_by_user_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("verified_at", sa.DateTime(timezone=True)), sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False), sa.Column("due_at", sa.DateTime(timezone=True), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('draft','issued_pending_transfer','proof_submitted','paid_verified','rejected_proof','overdue','cancelled')", name="ck_billing_invoice_status"),
        sa.CheckConstraint("currency IN ('MAD','EUR','USD')", name="ck_billing_invoice_currency"),
        sa.CheckConstraint("payment_method IN ('bank_transfer','purchase_order','certified_cheque')", name="ck_billing_invoice_payment_method"),
        sa.CheckConstraint("subtotal_minor >= 0 AND tax_minor >= 0 AND total_minor = subtotal_minor + tax_minor", name="ck_billing_invoice_amounts"))
    op.create_index("ix_billing_invoices_tenant_id", "billing_invoices", ["tenant_id"])
    op.create_index("ix_billing_invoice_tenant_created", "billing_invoices", ["tenant_id", "created_at"])
    op.create_index("ix_billing_invoice_status_created", "billing_invoices", ["status", "created_at"])
    op.create_index("ix_billing_invoices_invoice_number", "billing_invoices", ["invoice_number"], unique=True)

def downgrade():
    op.drop_table("billing_invoices")
    op.drop_table("invoice_number_counters")
