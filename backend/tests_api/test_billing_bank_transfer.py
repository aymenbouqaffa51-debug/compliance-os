"""End-to-end tenant bank-transfer invoice and superadmin verification lifecycle."""
from __future__ import annotations
import sys
from pathlib import Path
_BACKEND=Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path: sys.path.insert(0,str(_BACKEND))
from app.main import app
from fastapi.testclient import TestClient
from app import db, models, models_billing
from app.security import hash_password

PW="averylongpassword123"
def _c(): return TestClient(app,base_url="https://testserver")
def _register(c,email):
 r=c.post('/api/auth/register',json={'tenant_name':'Atlas SARL','email':email,'password':PW}); assert r.status_code==201,r.text
 return {'Authorization':'Bearer '+r.json()['access_token']},r.json()['access_token']
def _ops(c):
 s=db.SessionLocal(); email='finance-ops@kratossec.ma'
 try:
  u=s.query(models.User).filter_by(email=email).first()
  if u: u.role='superadmin'; u.email_verified=True
  else:
   t=models.Tenant(name='Ops',slug='ops-finance-b2b'); s.add(t); s.flush(); s.add(models.User(tenant_id=t.id,email=email,password_hash=hash_password(PW),role='superadmin',email_verified=True))
  s.commit()
 finally:s.close()
 r=c.post('/api/auth/login',json={'email':email,'password':PW}); assert r.status_code==200,r.text
 return {'Authorization':'Bearer '+r.json()['access_token']}

def test_bank_invoice_proof_approval_and_paid_pdf(monkeypatch,tmp_path):
 from app import storage
 monkeypatch.setenv('COMPLIANCE_EVIDENCE_DIR',str(tmp_path)); storage.reset_backend()
 monkeypatch.setenv('COMPANY_NAME','KratoSsec SARL'); monkeypatch.setenv('COMPANY_ICE','123456789000012'); monkeypatch.setenv('COMPANY_RC','RABAT-001'); monkeypatch.setenv('COMPANY_IF','12345678'); monkeypatch.setenv('COMPANY_ADDRESS','Rabat Morocco'); monkeypatch.setenv('COMPANY_RIB','123456789012345678901234'); monkeypatch.setenv('COMPANY_BANK_NAME','Bank Maroc'); monkeypatch.setenv('COMPANY_SWIFT','BMCE-MA')
 with _c() as c:
  tenant,_=_register(c,'finance-client@atlas.ma'); ops=_ops(c)
  payload={'plan_id':'growth','interval':'year','payment_method':'bank_transfer','currency':'MAD','client_legal_name':'Atlas SARL','client_ice':'001234567000099','client_rc':'RABAT-123','client_if':'456789','client_address':'Rabat, Morocco','billing_email':'compta@atlas.ma'}
  inv=c.post('/api/billing/invoices',headers=tenant,json=payload); assert inv.status_code==201,inv.text
  body=inv.json(); assert body['invoice_number'].startswith('FAC-2026-'); assert body['subtotal_ht']=='79000.00' and body['tva']=='15800.00' and body['total_ttc']=='94800.00'; assert body['issuer_name']=='KratoSsec SARL'
  second=c.post('/api/billing/invoices',headers=tenant,json={**payload,'plan_id':'starter'}); assert second.status_code==201,second.text; assert int(second.json()['invoice_number'].split('-')[-1])==int(body['invoice_number'].split('-')[-1])+1
  pdf=c.get('/api/billing/invoices/%s/pdf'%body['id'],headers=tenant); assert pdf.status_code==200 and pdf.content.startswith(b'%PDF-')
  from pypdf import PdfReader
  import io
  pdf_text=' '.join((page.extract_text() or '') for page in PdfReader(io.BytesIO(pdf.content)).pages)
  assert body['invoice_number'] in pdf_text and 'KratoSsec SARL' in pdf_text and '123456789012345678901234' in pdf_text
  proof=c.post('/api/billing/invoices/%s/proof'%body['id'],headers=tenant,data={'transfer_reference':'VIR-ATLAS-0042','transfer_date':'2026-11-27'},files={'file':('receipt.pdf',b'%PDF-1.4\nreceipt\n%%EOF','application/pdf')})
  assert proof.status_code==200,proof.text; assert proof.json()['status']=='proof_submitted'
  # A tenant admin cannot access the global finance queue.
  assert c.get('/api/operator/billing/invoices',headers=tenant).status_code==403
  q=c.get('/api/operator/billing/invoices',headers=ops); assert q.status_code==200,q.text
  proof_get=c.get('/api/operator/billing/invoices/%s/proof'%body['id'],headers=ops); assert proof_get.status_code==200
  verified=c.post('/api/operator/billing/invoices/%s/verify'%body['id'],headers=ops,json={}); assert verified.status_code==200,verified.text
  assert verified.json()['status']=='paid_verified'
  paid_pdf=c.get('/api/billing/invoices/%s/pdf?paid=true'%body['id'],headers=tenant); assert paid_pdf.status_code==200 and paid_pdf.content.startswith(b'%PDF-')
  s=db.SessionLocal()
  try:
   sub=s.query(models_billing.TenantSubscription).filter_by(tenant_id=body['tenant_id']).one()
   assert sub.provider=='manual' and sub.plan_id=='growth' and sub.status=='active'
   from app.models_workflows import NotificationOutbox
   assert s.query(NotificationOutbox).filter_by(tenant_id=body['tenant_id'],kind='billing_payment_verified').count()==1
   assert s.query(models.AuditLog).filter_by(tenant_id=body['tenant_id'],action='billing.invoice.payment_verified').count()==1
   assert s.query(models.AuditLog).filter_by(tenant_id=body['tenant_id'],action='billing.invoice.drafted').count()==2
   assert s.query(models.AuditLog).filter_by(tenant_id=body['tenant_id'],action='billing.invoice.issued').count()==2
  finally:s.close()
 storage.reset_backend()

def test_bank_invoice_tenant_isolation_and_reject_retry(monkeypatch,tmp_path):
 for k,v in {"COMPANY_NAME":"KratoSsec SARL","COMPANY_ICE":"123456789000012","COMPANY_RC":"RABAT-001","COMPANY_IF":"12345678","COMPANY_ADDRESS":"Rabat Morocco","COMPANY_RIB":"123456789012345678901234","COMPANY_BANK_NAME":"Bank Maroc","COMPANY_SWIFT":"BMCE-MA"}.items(): monkeypatch.setenv(k,v)
 from app import storage
 monkeypatch.setenv('COMPLIANCE_EVIDENCE_DIR',str(tmp_path)); storage.reset_backend()
 with _c() as c:
  a,_=_register(c,'atlas-owner@atlas.ma'); b,_=_register(c,'rival-owner@rival.ma'); ops=_ops(c)
  p={'plan_id':'starter','interval':'month','currency':'MAD','client_legal_name':'Atlas SARL','client_address':'Rabat','billing_email':'finance@atlas.ma'}
  inv=c.post('/api/billing/invoices',headers=a,json=p).json()
  assert c.get('/api/billing/invoices',headers=b).json()==[]
  assert c.get('/api/billing/invoices/%s/pdf'%inv['id'],headers=b).status_code==404
  bad=c.post('/api/billing/invoices/%s/proof'%inv['id'],headers=a,data={'transfer_reference':'VIR-01','transfer_date':'2026-11-27'},files={'file':('receipt.pdf',b'not a pdf','application/pdf')})
  assert bad.status_code==415
  ok=c.post('/api/billing/invoices/%s/proof'%inv['id'],headers=a,data={'transfer_reference':'VIR-01','transfer_date':'2026-11-27'},files={'file':('receipt.pdf',b'%PDF-1.4\nproof','application/pdf')})
  assert ok.status_code==200,ok.text
  rej=c.post('/api/operator/billing/invoices/%s/reject'%inv['id'],headers=ops,json={'reason':'Transfer amount does not match invoice'})
  assert rej.status_code==200 and rej.json()['status']=='rejected_proof'
  retry=c.post('/api/billing/invoices/%s/proof'%inv['id'],headers=a,data={'transfer_reference':'VIR-02','transfer_date':'2026-11-27'},files={'file':('receipt.pdf',b'%PDF-1.4\nproof2','application/pdf')})
  assert retry.status_code==200 and retry.json()['status']=='proof_submitted'
 storage.reset_backend()

def test_eur_invoice_uses_configured_quote_and_integer_minor_units(monkeypatch):
 for k,v in {"COMPANY_NAME":"KratoSsec SARL","COMPANY_ICE":"123456789000012","COMPANY_RC":"RABAT-001","COMPANY_IF":"12345678","COMPANY_ADDRESS":"Rabat Morocco","COMPANY_RIB":"123456789012345678901234","COMPANY_BANK_NAME":"Bank Maroc","COMPANY_SWIFT":"BMCE-MA","BILLING_MAD_PER_EUR":"10.8"}.items(): monkeypatch.setenv(k,v)
 with _c() as c:
  h,_=_register(c,'eur-client@atlas.ma')
  r=c.post('/api/billing/invoices',headers=h,json={'plan_id':'growth','interval':'month','currency':'EUR','client_legal_name':'Atlas SARL','client_address':'Rabat Morocco','billing_email':'finance@atlas.ma'})
  assert r.status_code==201,r.text
  body=r.json(); assert body['currency']=='EUR'; assert body['subtotal_ht_minor']==73148
  assert body['tva_minor']==14630 and body['total_ttc_minor']==87778

def test_stripe_webhook_is_disabled_in_virement_only_mode(monkeypatch):
 monkeypatch.setenv('BILLING_PROVIDER','virement')
 with _c() as c:
  r=c.post('/api/billing/webhook',content=b'{"type":"invoice.paid"}',headers={'stripe-signature':'invalid'})
  assert r.status_code==404 and 'disabled' in r.text.lower()

def test_invoice_creation_fails_closed_without_real_issuer_bank_details(monkeypatch):
 for key in ("COMPANY_NAME","COMPANY_ICE","COMPANY_RC","COMPANY_IF","COMPANY_ADDRESS","COMPANY_BANK_NAME","COMPANY_RIB","COMPANY_SWIFT"):
  monkeypatch.delenv(key,raising=False)
 with _c() as c:
  h,_=_register(c,'no-bank-details@atlas.ma')
  r=c.post('/api/billing/invoices',headers=h,json={'plan_id':'starter','interval':'month','currency':'MAD','client_legal_name':'Atlas SARL','client_address':'Rabat Morocco','billing_email':'finance@atlas.ma'})
  assert r.status_code==503 and 'COMPANY_RIB' in r.text


def test_bank_details_are_not_advertised_as_ready_without_full_issuer_configuration(monkeypatch):
    """The UI readiness flag must match the invoice endpoint's fail-closed requirements."""
    required = {
        "COMPANY_NAME": "KratoSsec SARL", "COMPANY_ICE": "123456789000012",
        "COMPANY_RC": "RABAT-001", "COMPANY_IF": "12345678",
        "COMPANY_ADDRESS": "Rabat Morocco", "COMPANY_BANK_NAME": "Bank Maroc",
        "COMPANY_RIB": "123456789012345678901234", "COMPANY_SWIFT": "BMCE-MA",
    }
    for key, value in required.items():
        monkeypatch.setenv(key, value)
    with _c() as c:
        tenant, _ = _register(c, "bank-details-ready@atlas.ma")
        assert c.get("/api/billing/bank-details", headers=tenant).json()["configured"] is True
        monkeypatch.delenv("COMPANY_IF")
        assert c.get("/api/billing/bank-details", headers=tenant).json()["configured"] is False
        monkeypatch.setenv("COMPANY_IF", required["COMPANY_IF"])
        monkeypatch.setenv("COMPANY_RIB", "1234")
        assert c.get("/api/billing/bank-details", headers=tenant).json()["configured"] is False
