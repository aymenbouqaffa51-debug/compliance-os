"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { api, download } from "@/lib/api";
import type { BillingPlan } from "@/lib/api";
import { useI18n } from "@/lib/locale";

type InvoiceStatus = "issued_pending_transfer" | "proof_submitted" | "paid_verified" | "rejected_proof" | "overdue" | "cancelled";
type Invoice = {
  id: string; invoice_number: string; plan_id: string; interval: string; payment_method: string;
  currency: string; subtotal_ht: string; tva: string; total_ttc: string; status: InvoiceStatus;
  proof_submitted: boolean; transfer_reference: string; transfer_date: string;
  client_legal_name: string; due_at: string; created_at?: string; rejection_reason?: string | null;
};
type Bank = { holder: string; bank: string; rib: string; iban: string; swift: string; configured: boolean };
type PaymentMethod = "bank_transfer" | "purchase_order" | "certified_cheque";

const STATUS: Record<InvoiceStatus, { en: string; fr: string; step: number; tone: string }> = {
  issued_pending_transfer: { en: "Awaiting payment", fr: "En attente de paiement", step: 1, tone: "info" },
  proof_submitted: { en: "Under finance review", fr: "En vérification finance", step: 2, tone: "warn" },
  paid_verified: { en: "Payment verified", fr: "Paiement vérifié", step: 3, tone: "ok" },
  rejected_proof: { en: "Action required", fr: "Action requise", step: 1, tone: "bad" },
  overdue: { en: "Overdue", fr: "Échue", step: 1, tone: "bad" },
  cancelled: { en: "Cancelled", fr: "Annulée", step: 0, tone: "neutral" },
};

const inputClass = "field mt-1.5 w-full";
const labelClass = "block text-[12px] font-medium text-[var(--text-dim)]";
const panelClass = "rounded-2xl border border-[var(--line)] bg-[var(--surface)]";

function localDate(): string {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`;
}
function money(value: string | number, currency: string, locale: string): string {
  const amount = typeof value === "number" ? value : Number(value);
  return new Intl.NumberFormat(locale === "fr" ? "fr-MA" : "en-US", { style: "currency", currency, minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(Number.isFinite(amount) ? amount : 0);
}
function dateLabel(value: string | undefined, locale: string): string {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return new Intl.DateTimeFormat(locale === "fr" ? "fr-MA" : "en-GB", { dateStyle: "medium" }).format(parsed);
}

export function BankTransferBilling({ plans, role }: { plans: BillingPlan[]; role: string }) {
  const { locale } = useI18n();
  const fr = locale === "fr";
  const [rows, setRows] = useState<Invoice[]>([]);
  const [bank, setBank] = useState<Bank | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [plan, setPlan] = useState(plans.find((item) => item.id === "growth" && !item.price_on_application)?.id || plans.find((item) => !item.price_on_application)?.id || "");
  const [interval, setInterval] = useState<"month" | "year">("month");
  const [method, setMethod] = useState<PaymentMethod>("bank_transfer");
  const [company, setCompany] = useState("");
  const [ice, setIce] = useState("");
  const [rc, setRc] = useState("");
  const [ifNo, setIfNo] = useState("");
  const [address, setAddress] = useState("");
  const [email, setEmail] = useState("");
  const [proofFor, setProofFor] = useState("");
  const [proof, setProof] = useState<File | null>(null);
  const [reference, setReference] = useState("");
  const [transferDate, setTransferDate] = useState(localDate);

  const selectedPlan = plans.find((item) => item.id === plan);
  const invoicePrice = selectedPlan ? (interval === "year" ? selectedPlan.price_mad_annual : selectedPlan.price_mad) : 0;
  const invoiceTotal = selectedPlan ? (interval === "year" ? selectedPlan.price_mad_annual_with_vat : selectedPlan.price_mad_with_vat) : 0;
  const loadingText = fr ? "Chargement des informations de facturation…" : "Loading billing information…";

  const load = useCallback(async () => {
    if (role === "superadmin") { setRows([]); setBank(null); setLoading(false); return; }
    setLoading(true); setError("");
    try {
      const [invoices, bankDetails] = await Promise.all([
        api<Invoice[]>("/api/billing/invoices"), api<Bank>("/api/billing/bank-details"),
      ]);
      setRows(invoices); setBank(bankDetails);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : (fr ? "Impossible de charger la facturation." : "Could not load billing records."));
    } finally { setLoading(false); }
  }, [role, fr]);
  useEffect(() => { void load(); }, [load]);

  const copy = useCallback(async (value: string, label: string) => {
    try { await navigator.clipboard.writeText(value); setNotice(fr ? `${label} copié` : `${label} copied`); }
    catch { setError(fr ? "Le presse-papiers est indisponible. Sélectionnez la valeur pour la copier." : "Clipboard unavailable. Select the value to copy it."); }
  }, [fr]);

  async function createInvoice(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setError(""); setNotice("");
    if (!selectedPlan || selectedPlan.price_on_application) { setError(fr ? "Choisissez une formule avec tarif publié ou demandez un devis." : "Choose a published-price plan or request a quote."); return; }
    if (!/^\d{15}$/.test(ice.replace(/\s/g, ""))) { setError(fr ? "L’ICE client doit contenir exactement 15 chiffres." : "Customer ICE must contain exactly 15 digits."); return; }
    setBusy(true);
    try {
      const created = await api<Invoice>("/api/billing/invoices", { method: "POST", body: JSON.stringify({
        plan_id: plan, interval, payment_method: method, currency: "MAD", client_legal_name: company.trim(),
        client_ice: ice.replace(/\s/g, ""), client_rc: rc.trim(), client_if: ifNo.trim(), client_address: address.trim(), billing_email: email.trim(),
      }) });
      setNotice(fr ? `Facture proforma ${created.invoice_number} créée.` : `Proforma ${created.invoice_number} created.`);
      await load();
    } catch (cause) { setError(cause instanceof Error ? cause.message : (fr ? "Création de la facture impossible." : "Invoice creation failed.")); }
    finally { setBusy(false); }
  }

  async function submitProof(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (!proof || !proofFor) return;
    const allowedTypes = ["application/pdf", "image/png", "image/jpeg"];
    if (!allowedTypes.includes(proof.type) || proof.size > 8 * 1024 * 1024) {
      setError(fr ? "Format invalide ou fichier supérieur à 8 Mo. Utilisez un PDF, PNG ou JPG." : "Unsupported file type or file exceeds 8 MB. Use PDF, PNG or JPG.");
      return;
    }
    setBusy(true); setError(""); setNotice("");
    try {
      const form = new FormData(); form.set("file", proof); form.set("transfer_reference", reference.trim()); form.set("transfer_date", transferDate);
      await api(`/api/billing/invoices/${proofFor}/proof`, { method: "POST", body: form });
      setProofFor(""); setProof(null); setReference(""); setNotice(fr ? "Justificatif transmis. Le paiement reste en attente de vérification." : "Receipt submitted. Payment remains pending finance verification.");
      await load();
    } catch (cause) { setError(cause instanceof Error ? cause.message : (fr ? "Envoi du justificatif impossible." : "Receipt upload failed.")); }
    finally { setBusy(false); }
  }

  async function cancelInvoice(id: string) {
    if (!window.confirm(fr ? "Annuler cette facture non payée ?" : "Cancel this unpaid invoice?")) return;
    setBusy(true); setError("");
    try { await api(`/api/billing/invoices/${id}/cancel`, { method: "POST" }); setNotice(fr ? "Facture annulée." : "Invoice cancelled."); await load(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : (fr ? "Annulation impossible." : "Cancellation failed.")); }
    finally { setBusy(false); }
  }

  if (role === "superadmin") return <section className={`${panelClass} ks-billing-operator mb-6 p-5 sm:p-6`}><OperatorQueue fr={fr} /></section>;

  return <section className="ks-billing mb-7 space-y-5" aria-labelledby="bank-billing-title">
    <header className="ks-billing-hero flex flex-wrap items-start justify-between gap-3">
      <div className="max-w-2xl">
        <p className="eyebrow">{fr ? "FACTURATION B2B · MAROC & MENA" : "B2B BILLING · MOROCCO & MENA"}</p>
        <h2 id="bank-billing-title" className="mt-1 text-2xl font-semibold tracking-tight">{fr ? "Facturation et paiement entreprise" : "Business billing & payments"}</h2>
        <p className="mt-2 text-sm leading-6 text-dim">{fr ? "Le virement bancaire est le parcours prioritaire. Recevez une facture proforma, effectuez le virement, puis transmettez le justificatif pour vérification par notre équipe finance." : "Bank transfer is the primary payment route. Request a proforma, make the transfer, then submit the receipt for review by our finance team."}</p>
      </div>
      <span className="inline-flex items-center gap-2 rounded-full border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3 py-1.5 text-xs font-semibold text-[var(--ok)]"><span className="h-1.5 w-1.5 rounded-full bg-current" />{fr ? "Virement prioritaire" : "Bank transfer first"}</span>
    </header>

    <div className="grid gap-3 sm:grid-cols-3" aria-label={fr ? "Étapes de paiement" : "Payment steps"}>
      {[["01", fr ? "Choisir une formule" : "Choose a plan", fr ? "Prix et période" : "Price and term"], ["02", fr ? "Recevoir la proforma" : "Get your proforma", fr ? "Référence de virement" : "Transfer reference"], ["03", fr ? "Payer et transmettre" : "Pay and submit", fr ? "Vérification finance" : "Finance verification"]].map(([number, title, detail], index) => <div key={number} className={`${panelClass} ks-billing-step flex items-center gap-3 p-3.5`}><span className="grid h-9 w-9 shrink-0 place-items-center rounded-xl bg-[var(--tint-2)] text-xs font-bold text-[var(--text)]">{number}</span><div className="min-w-0"><p className="text-sm font-semibold">{title}</p><p className="mt-0.5 text-xs text-dim">{detail}</p></div>{index < 2 && <span className="ms-auto hidden text-dim sm:block">→</span>}</div>)}
    </div>

    <aside className={`${panelClass} ks-billing-transfer-guidance grid gap-3 p-4 sm:grid-cols-[auto_minmax(0,1fr)] sm:items-start sm:p-5`} aria-label={fr ? "Informations sur le virement" : "Bank transfer guidance"}>
      <span className="grid h-10 w-10 place-items-center rounded-xl bg-[var(--tint-2)] text-lg" aria-hidden="true">↗</span>
      <div>
        <h3 className="text-sm font-semibold">{fr ? "Un seul bénéficiaire, depuis votre banque habituelle" : "One beneficiary account, paid from your usual bank"}</h3>
        <p className="mt-1 text-sm leading-6 text-dim">{fr ? "Effectuez un virement domestique depuis toute banque marocaine proposant ce service, vers le RIB/IBAN bénéficiaire indiqué sur votre proforma. Il n’est pas nécessaire de connecter séparément chaque banque émettrice à KratoSsec." : "Pay by domestic transfer from any Moroccan bank that offers domestic transfers, using the beneficiary RIB/IBAN shown on your proforma. You do not need a separate sending-bank integration with KratoSsec."}</p>
        <p className="mt-2 text-xs leading-5 text-dim">{fr ? "Indiquez le numéro de proforma comme référence. Le justificatif ne vaut pas encaissement : notre équipe Finance rapproche le virement du relevé bancaire avant de confirmer le paiement." : "Use the proforma number as the transfer reference. A submitted receipt is not proof that funds have cleared: Finance matches the transfer against the bank statement before confirming payment."}</p>
        <p className="mt-2 text-xs leading-5 text-dim">{fr ? "Le paiement par carte via Stripe n’est proposé que pour une entité marchande réellement éligible dans un pays directement pris en charge. Le Maroc n’est pas actuellement pris en charge comme pays d’établissement marchand direct par Stripe." : "Stripe card checkout is offered only for a genuinely eligible merchant entity in a directly supported country. Morocco is not currently supported as a direct Stripe merchant country."}</p>
      </div>
    </aside>

    {error && <div role="alert" className="rounded-xl border border-[var(--bad-border)] bg-[var(--bad-soft)] px-4 py-3 text-sm text-[var(--bad)]"><strong>{fr ? "Une action est nécessaire" : "Action needed"}</strong><p className="mt-1 break-words">{error}</p></div>}
    {notice && <div role="status" className="rounded-xl border border-[var(--ok-border)] bg-[var(--ok-soft)] px-4 py-3 text-sm text-[var(--ok)]">{notice}</div>}

    <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1.25fr)_minmax(300px,.75fr)]">
      <form onSubmit={createInvoice} className={`${panelClass} ks-billing-order p-4 sm:p-6`}>
        <div className="flex flex-wrap items-start justify-between gap-2"><div><p className="text-xs font-semibold uppercase tracking-[.12em] text-[var(--text-mute)]">{fr ? "Nouvelle commande" : "New order"}</p><h3 className="mt-1 text-lg font-semibold">{fr ? "Créer une facture proforma" : "Create a proforma invoice"}</h3></div><span className="rounded-lg bg-[var(--tint-2)] px-2.5 py-1 text-[11px] font-medium text-dim">MAD · HT + TVA</span></div>
        <div className="mt-5 grid gap-4 sm:grid-cols-2">
          <label className={labelClass}>{fr ? "Formule" : "Plan"}<select className={inputClass} value={plan} onChange={(event) => setPlan(event.target.value)} required>{plans.filter((item) => !item.price_on_application).map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
          <label className={labelClass}>{fr ? "Périodicité" : "Billing term"}<select className={inputClass} value={interval} onChange={(event) => setInterval(event.target.value as "month" | "year")}><option value="month">{fr ? "Mensuelle" : "Monthly"}</option><option value="year">{fr ? "Annuelle" : "Annual"}</option></select></label>
          <label className={`${labelClass} sm:col-span-2`}>{fr ? "Mode de règlement" : "Settlement method"}<select className={inputClass} value={method} onChange={(event) => setMethod(event.target.value as PaymentMethod)}><option value="bank_transfer">{fr ? "Virement bancaire (recommandé)" : "Bank transfer (recommended)"}</option><option value="purchase_order">{fr ? "Bon de commande · paiement par virement" : "Purchase order · settled by bank transfer"}</option><option value="certified_cheque">{fr ? "Chèque certifié" : "Certified cheque"}</option></select><span className="mt-1.5 block text-[11px] font-normal leading-5 text-dim">{fr ? "Aucun paiement n’est prélevé en ligne. Le règlement est vérifié manuellement par l’équipe finance." : "No online charge is taken. Settlement is verified manually by the finance team."}</span></label>
        </div>

        <div className="mt-5 rounded-xl border border-[var(--line)] bg-[var(--surface-2)] p-4">
          <div className="flex items-center justify-between gap-3"><span className="text-xs font-semibold uppercase tracking-wider text-dim">{fr ? "Récapitulatif estimatif" : "Estimated summary"}</span><span className="text-[11px] text-dim">{fr ? "Tarif catalogue" : "Catalogue price"}</span></div>
          <div className="mt-3 flex items-end justify-between gap-3"><div><p className="text-sm font-medium">{selectedPlan?.name || "—"} · {interval === "year" ? (fr ? "annuel" : "annual") : (fr ? "mensuel" : "monthly")}</p><p className="mt-1 text-xs text-dim">{fr ? "Montant HT" : "Subtotal excl. tax"}</p></div><p className="text-lg font-semibold tabular-nums">{money(invoicePrice, "MAD", locale)}</p></div>
          <div className="mt-3 flex justify-between border-t border-[var(--line)] pt-3 text-sm"><span className="text-dim">{fr ? "Total TTC indicatif" : "Estimated total incl. VAT"}</span><strong className="tabular-nums">{money(invoiceTotal, "MAD", locale)}</strong></div>
          <p className="mt-2 text-[11px] leading-5 text-dim">{fr ? "Le montant définitif, le taux de TVA applicable et l’échéance figurent sur la proforma émise par le serveur. Vérifiez leur traitement avec votre comptable." : "The final amount, applicable VAT rate and due date are set on the server-issued proforma. Confirm tax treatment with your accountant."}</p>
        </div>

        <div className="mt-5 border-t border-[var(--line)] pt-5"><h4 className="text-sm font-semibold">{fr ? "Informations légales de facturation" : "Legal billing details"}</h4><p className="mt-1 text-xs text-dim">{fr ? "Ces informations seront enregistrées sur la facture. Vérifiez leur exactitude avant émission." : "These details will be recorded on the invoice. Check them carefully before issuing."}</p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className={`${labelClass} sm:col-span-2`}>{fr ? "Raison sociale" : "Registered company name"}<input className={inputClass} value={company} onChange={(event) => setCompany(event.target.value)} autoComplete="organization" minLength={2} maxLength={200} required placeholder={fr ? "Ex. Atlas Technologies SARL" : "e.g. Atlas Technologies SARL"} /></label>
            <label className={labelClass}>ICE client<input className={inputClass} value={ice} onChange={(event) => setIce(event.target.value)} inputMode="numeric" autoComplete="off" maxLength={20} required placeholder="15 digits" aria-describedby="ice-help" /><span id="ice-help" className="mt-1 block text-[11px] font-normal text-dim">{fr ? "15 chiffres, sans espaces." : "15 digits, no spaces."}</span></label>
            <label className={labelClass}>{fr ? "Registre de commerce (RC)" : "Trade register (RC)"}<input className={inputClass} value={rc} onChange={(event) => setRc(event.target.value)} maxLength={64} placeholder={fr ? "Facultatif" : "Optional"} /></label>
            <label className={labelClass}>{fr ? "Identifiant fiscal (IF)" : "Tax ID (IF)"}<input className={inputClass} value={ifNo} onChange={(event) => setIfNo(event.target.value)} maxLength={64} placeholder={fr ? "Facultatif" : "Optional"} /></label>
            <label className={labelClass}>{fr ? "Email de facturation" : "Billing email"}<input className={inputClass} type="email" value={email} onChange={(event) => setEmail(event.target.value)} autoComplete="email" maxLength={254} required placeholder="finance@company.ma" /></label>
            <label className={`${labelClass} sm:col-span-2`}>{fr ? "Adresse complète" : "Full billing address"}<textarea className={`${inputClass} min-h-[76px] resize-y`} value={address} onChange={(event) => setAddress(event.target.value)} autoComplete="street-address" minLength={5} maxLength={1000} required placeholder={fr ? "Adresse, ville, code postal, pays" : "Street, city, postal code, country"} /></label>
          </div>
        </div>
        <button type="submit" disabled={busy || loading || !bank?.configured || !selectedPlan} className="btn btn-primary mt-5 flex w-full items-center justify-center gap-2 py-3 disabled:cursor-not-allowed disabled:opacity-50">{busy ? (fr ? "Traitement…" : "Processing…") : (fr ? "Émettre la facture proforma" : "Issue proforma invoice")}<span aria-hidden="true">→</span></button>
        {!bank?.configured && !loading && <p className="mt-2 text-center text-xs text-[var(--warn)]">{fr ? "L’émission est suspendue : les coordonnées bancaires de l’émetteur ne sont pas configurées." : "Issuing is paused: issuer bank details are not configured."}</p>}
        <p className="mt-3 text-center text-[11px] leading-5 text-dim">{fr ? "L’émission crée une obligation de paiement, pas une activation immédiate. Votre espace est activé après confirmation du règlement." : "Issuing creates a payment request, not immediate activation. Your workspace is activated after settlement is verified."}</p>
      </form>

      <aside className="space-y-4">
        <div className={`${panelClass} ks-billing-bank overflow-hidden`}>
          <div className="border-b border-[var(--line)] bg-[var(--surface-2)] p-4"><p className="text-xs font-semibold uppercase tracking-wider text-dim">{fr ? "Paiement sécurisé" : "Secure settlement"}</p><h3 className="mt-1 text-lg font-semibold">{fr ? "Coordonnées bancaires" : "Bank instructions"}</h3><p className="mt-1 text-xs leading-5 text-dim">{fr ? "Utilisez uniquement les coordonnées affichées sur une facture KratoSsec émise." : "Only use the bank details shown on an issued KratoSsec invoice."}</p></div>
          <div className="space-y-3 p-4">
            {loading ? <div className="space-y-3"><div className="shimmer h-4 w-2/3 rounded"/><div className="shimmer h-8 rounded"/><div className="shimmer h-8 rounded"/></div> : bank?.configured ? <>
              <BankField label={fr ? "Bénéficiaire" : "Account holder"} copyLabel={fr ? "Copier" : "Copy"} value={bank.holder} onCopy={() => void copy(bank.holder, fr ? "Bénéficiaire" : "Account holder")} />
              <BankField label={fr ? "Banque" : "Bank"} copyLabel={fr ? "Copier" : "Copy"} value={bank.bank} onCopy={() => void copy(bank.bank, fr ? "Banque" : "Bank")} />
              <BankField label="RIB · 24 chiffres" copyLabel={fr ? "Copier" : "Copy"} value={bank.rib} mono onCopy={() => void copy(bank.rib, "RIB")} />
              {bank.iban && <BankField label="IBAN" copyLabel={fr ? "Copier" : "Copy"} value={bank.iban} mono onCopy={() => void copy(bank.iban, "IBAN")} />}
              {bank.swift && <BankField label="SWIFT / BIC" copyLabel={fr ? "Copier" : "Copy"} value={bank.swift} mono onCopy={() => void copy(bank.swift, "SWIFT")} />}
              <div className="rounded-xl border border-[var(--info-border)] bg-[var(--info-soft)] p-3"><p className="text-xs font-semibold text-[var(--info)]">{fr ? "Référence obligatoire" : "Required transfer reference"}</p><p className="mt-1 text-sm font-semibold text-[var(--text)]">{fr ? "Numéro FAC de votre facture" : "Your invoice FAC number"}</p><p className="mt-1 text-[11px] leading-5 text-dim">{fr ? "Sans cette référence, le rapprochement du virement peut être retardé." : "Missing this reference may delay transfer matching."}</p></div>
            </> : <div className="rounded-xl border border-[var(--warn-border)] bg-[var(--warn-soft)] p-3 text-sm text-[var(--warn)]">{fr ? "Les coordonnées bancaires ne sont pas encore disponibles. Contactez l’équipe finance avant tout paiement." : "Bank details are not available yet. Contact finance before making any payment."}</div>}
          </div>
        </div>
        <div className={`${panelClass} ks-billing-assurance p-4`}><div className="flex items-center gap-2"><span className="grid h-8 w-8 place-items-center rounded-lg bg-[var(--tint-2)]">⌁</span><h3 className="text-sm font-semibold">{fr ? "Contrôle et activation" : "Review & activation"}</h3></div><ul className="mt-3 space-y-2 text-xs leading-5 text-dim"><li>• {fr ? "Un reçu envoyé n’est pas une preuve de fonds reçus." : "A submitted receipt is not proof that funds have cleared."}</li><li>• {fr ? "L’équipe finance vérifie le montant, la référence et le relevé bancaire." : "Finance verifies the amount, reference and bank statement."}</li><li>• {fr ? "L’abonnement est activé uniquement après validation." : "The subscription activates only after approval."}</li></ul></div>
      </aside>
    </div>

    <section className={`${panelClass} p-4 sm:p-6`} aria-labelledby="invoice-history-title">
      <div className="flex flex-wrap items-end justify-between gap-2"><div><p className="text-xs font-semibold uppercase tracking-wider text-dim">{fr ? "Documents" : "Documents"}</p><h3 id="invoice-history-title" className="mt-1 text-lg font-semibold">{fr ? "Historique des factures" : "Invoice history"}</h3><p className="mt-1 text-xs text-dim">{fr ? "Vos proformas, justificatifs et factures acquittées au même endroit." : "Your proformas, payment receipts and paid invoices in one place."}</p></div><button type="button" className="btn btn-ghost" onClick={() => void load()} disabled={loading}>{fr ? "Actualiser" : "Refresh"}</button></div>
      {loading ? <div className="mt-4 space-y-3"><div className="shimmer h-16 rounded-xl"/><div className="shimmer h-16 rounded-xl"/></div> : rows.length === 0 ? <div className="mt-4 rounded-xl border border-dashed border-[var(--line)] px-4 py-8 text-center"><p className="text-sm font-semibold">{fr ? "Aucune facture pour le moment" : "No invoices yet"}</p><p className="mx-auto mt-1 max-w-md text-xs leading-5 text-dim">{fr ? "Votre première facture proforma apparaîtra ici après émission. Vous pourrez ensuite télécharger le PDF et transmettre le justificatif." : "Your first proforma will appear here after issue. You can then download the PDF and submit the transfer receipt."}</p></div> : <div className="mt-4 space-y-3">{rows.map((row) => <InvoiceCard key={row.id} row={row} fr={fr} locale={locale} busy={busy} onProof={() => { setProofFor(row.id); setProof(null); setReference(""); }} onCancel={() => void cancelInvoice(row.id)} />)}</div>}
    </section>

    {proofFor && <div className="ks-billing-modal fixed inset-0 z-[100] grid place-items-center bg-black/55 p-3" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setProofFor(""); }}><form onSubmit={submitProof} role="dialog" aria-modal="true" aria-labelledby="proof-title" onKeyDown={(event) => { if (event.key === "Escape") setProofFor(""); }} className={`${panelClass} w-full max-w-xl p-5 shadow-2xl sm:p-6`}><div className="flex items-start justify-between gap-3"><div><p className="text-xs font-semibold uppercase tracking-wider text-dim">{fr ? "Étape 3 · Justificatif" : "Step 3 · Receipt"}</p><h3 id="proof-title" className="mt-1 text-lg font-semibold">{fr ? "Transmettre le justificatif de virement" : "Submit bank transfer receipt"}</h3><p className="mt-1 text-xs leading-5 text-dim">{fr ? "PDF, PNG ou JPG · 8 Mo maximum. Le paiement restera en vérification jusqu’à validation par finance." : "PDF, PNG or JPG · 8 MB maximum. Payment remains under review until finance approves it."}</p></div><button type="button" className="btn btn-ghost" onClick={() => setProofFor("")} aria-label={fr ? "Fermer" : "Close"}>×</button></div><div className="mt-5 grid gap-4 sm:grid-cols-2"><label className={labelClass}>{fr ? "Référence du virement" : "Transfer reference"}<input className={inputClass} required autoFocus minLength={3} maxLength={120} value={reference} onChange={(event) => setReference(event.target.value)} /></label><label className={labelClass}>{fr ? "Date du virement" : "Transfer date"}<input className={inputClass} type="date" required max={localDate()} value={transferDate} onChange={(event) => setTransferDate(event.target.value)} /></label><label className={`${labelClass} sm:col-span-2`}>{fr ? "Justificatif" : "Receipt file"}<input className="mt-2 block w-full text-sm" type="file" required accept="application/pdf,image/png,image/jpeg,.pdf,.png,.jpg,.jpeg" onChange={(event) => setProof(event.target.files?.[0] || null)} /><span className="mt-1 block text-[11px] font-normal text-dim">{proof ? `${proof.name} · ${(proof.size / 1024 / 1024).toFixed(2)} MB` : (fr ? "Ne téléversez pas de mot de passe, identifiant bancaire ou document sans rapport." : "Do not upload passwords, banking credentials or unrelated documents.")}</span></label></div>{error && <p role="alert" className="mt-3 text-sm text-[var(--bad)]">{error}</p>}<div className="mt-5 flex flex-wrap justify-end gap-2"><button type="button" className="btn btn-ghost" onClick={() => setProofFor("")}>{fr ? "Annuler" : "Cancel"}</button><button type="submit" className="btn btn-primary" disabled={busy || !proof || !reference.trim()}>{busy ? (fr ? "Envoi…" : "Uploading…") : (fr ? "Envoyer pour vérification" : "Submit for review")}</button></div></form></div>}
  </section>;
}

function BankField({ label, value, mono, copyLabel, onCopy }: { label: string; value: string; mono?: boolean; copyLabel: string; onCopy: () => void }) {
  return <div className="min-w-0"><p className="text-[11px] font-medium text-dim">{label}</p><div className="mt-1 flex items-center gap-2"><p className={`min-w-0 flex-1 break-all text-sm font-semibold ${mono ? "font-mono tracking-wide" : ""}`}>{value}</p><button type="button" className="btn btn-ghost shrink-0 px-2 py-1 text-xs" onClick={onCopy}>{copyLabel}</button></div></div>;
}

function InvoiceCard({ row, fr, locale, busy, onProof, onCancel }: { row: Invoice; fr: boolean; locale: string; busy: boolean; onProof: () => void; onCancel: () => void }) {
  const status = STATUS[row.status] || STATUS.issued_pending_transfer;
  const toneClass = status.tone === "ok" ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--ok)]" : status.tone === "bad" ? "border-[var(--bad-border)] bg-[var(--bad-soft)] text-[var(--bad)]" : status.tone === "warn" ? "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--warn)]" : status.tone === "info" ? "border-[var(--info-border)] bg-[var(--info-soft)] text-[var(--info)]" : "border-[var(--line)] bg-[var(--surface-2)] text-dim";
  const actions = <div className="flex flex-wrap gap-2"><button type="button" className="btn btn-ghost px-3 py-1.5 text-xs" onClick={() => void download(`/api/billing/invoices/${row.id}/pdf`, `${row.invoice_number}.pdf`)}>{fr ? "Télécharger PDF" : "Download PDF"}</button>{["issued_pending_transfer", "rejected_proof", "overdue"].includes(row.status) && <button type="button" className="btn btn-primary px-3 py-1.5 text-xs" onClick={onProof}>{fr ? "Transmettre le justificatif" : "Submit receipt"}</button>}{row.status === "paid_verified" && <button type="button" className="btn btn-secondary px-3 py-1.5 text-xs" onClick={() => void download(`/api/billing/invoices/${row.id}/pdf?paid=true`, `${row.invoice_number}-paid.pdf`)}>{fr ? "Facture acquittée" : "Paid invoice"}</button>}{["issued_pending_transfer", "rejected_proof"].includes(row.status) && <button type="button" className="btn btn-ghost px-3 py-1.5 text-xs text-[var(--bad)]" disabled={busy} onClick={onCancel}>{fr ? "Annuler" : "Cancel"}</button>}</div>;
  return <article className="ks-billing-invoice rounded-xl border border-[var(--line)] p-4"><div className="flex flex-wrap items-start justify-between gap-3"><div className="min-w-0"><div className="flex flex-wrap items-center gap-2"><h4 className="font-mono text-sm font-semibold">{row.invoice_number}</h4><span className={`rounded-full border px-2.5 py-1 text-[10px] font-semibold ${toneClass}`}>{fr ? status.fr : status.en}</span></div><p className="mt-1 text-xs text-dim">{row.plan_id} · {row.interval === "year" ? (fr ? "Annuel" : "Annual") : (fr ? "Mensuel" : "Monthly")} · {dateLabel(row.created_at, locale)}</p></div><div className="text-end"><p className="text-[11px] text-dim">{fr ? "Total TTC" : "Total incl. tax"}</p><p className="mt-0.5 text-lg font-semibold tabular-nums">{money(row.total_ttc, row.currency, locale)}</p></div></div>
    <div className="mt-4 grid grid-cols-3 gap-2">{[[fr ? "HT" : "Subtotal", row.subtotal_ht], [fr ? "TVA" : "VAT", row.tva], [fr ? "Échéance" : "Due date", dateLabel(row.due_at, locale)]].map(([label, value]) => <div key={label} className="rounded-lg bg-[var(--surface-2)] p-2.5"><p className="text-[10px] text-dim">{label}</p><p className="mt-1 break-words text-xs font-semibold tabular-nums">{label === (fr ? "Échéance" : "Due date") ? value : money(value, row.currency, locale)}</p></div>)}</div>
    <div className="mt-4 flex items-center gap-1" aria-label={fr ? "Progression du paiement" : "Payment progress"}>{[1, 2, 3].map((step) => <span key={step} className={`h-1.5 flex-1 rounded-full ${step <= status.step ? (row.status === "paid_verified" ? "bg-[var(--ok)]" : row.status === "rejected_proof" || row.status === "overdue" ? "bg-[var(--bad)]" : "bg-[var(--accent)]") : "bg-[var(--line)]"}`} />)}</div>
    {row.status === "rejected_proof" && row.rejection_reason && <p className="mt-3 rounded-lg border border-[var(--bad-border)] bg-[var(--bad-soft)] p-3 text-xs text-[var(--bad)]"><strong>{fr ? "Motif de rejet : " : "Reason for rejection: "}</strong>{row.rejection_reason}</p>}
    <div className="mt-4 flex flex-wrap items-center justify-between gap-3">{row.status === "proof_submitted" ? <p className="text-xs text-dim">{fr ? "Justificatif reçu · en attente de contrôle manuel." : "Receipt received · awaiting manual verification."}</p> : <span className="text-[11px] text-dim">{fr ? "Référence : " : "Reference: "}{row.invoice_number}</span>}{actions}</div>
  </article>;
}

function OperatorQueue({ fr }: { fr: boolean }) {
  const [queue, setQueue] = useState<Invoice[]>([]);
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busyId, setBusyId] = useState("");
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => { setLoading(true); try { setQueue(await api<Invoice[]>("/api/operator/billing/invoices")); setError(""); } catch (cause) { setError(cause instanceof Error ? cause.message : (fr ? "File finance indisponible." : "Finance queue unavailable.")); } finally { setLoading(false); } }, [fr]);
  useEffect(() => { void load(); }, [load]);
  const pending = useMemo(() => queue.filter((item) => item.status === "proof_submitted"), [queue]);
  async function decide(id: string, action: "verify" | "reject") {
    if (action === "reject" && (reasons[id] || "").trim().length < 5) { setError(fr ? "Le motif de rejet doit contenir au moins 5 caractères." : "Rejection reason must be at least 5 characters."); return; }
    if (action === "verify" && !window.confirm(fr ? "Confirmer que le virement a été rapproché sur le relevé bancaire ?" : "Confirm the transfer has been matched against the bank statement?")) return;
    setBusyId(id); setError("");
    try { await api(`/api/operator/billing/invoices/${id}/${action}`, { method: "POST", body: JSON.stringify({ reason: reasons[id] || "" }) }); await load(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : (fr ? "Décision impossible." : "Decision failed.")); }
    finally { setBusyId(""); }
  }
  return <div><div className="flex flex-wrap items-center justify-between gap-3"><div><p className="eyebrow">{fr ? "ESPACE OPÉRATEUR" : "OPERATOR WORKSPACE"}</p><h2 className="mt-1 text-xl font-semibold">{fr ? "Vérification des paiements" : "Payment verification"}</h2><p className="mt-1 text-sm text-dim">{fr ? "Rapprochez chaque justificatif avec le relevé bancaire avant toute activation." : "Match each receipt against the bank statement before activating a subscription."}</p></div><button type="button" className="btn btn-ghost" onClick={() => void load()} disabled={loading}>{fr ? "Actualiser" : "Refresh"}</button></div>
    {error && <p role="alert" className="mt-3 rounded-lg bg-[var(--bad-soft)] p-3 text-sm text-[var(--bad)]">{error}</p>}
    {loading ? <div className="mt-4 shimmer h-24 rounded-xl"/> : pending.length === 0 ? <div className="mt-5 rounded-xl border border-dashed border-[var(--line)] p-8 text-center"><p className="text-sm font-semibold">{fr ? "Aucun justificatif en attente" : "No receipts awaiting review"}</p><p className="mt-1 text-xs text-dim">{fr ? "Les nouveaux justificatifs apparaîtront ici." : "Newly submitted receipts will appear here."}</p></div> : <div className="mt-5 space-y-3">{pending.map((row) => <article key={row.id} className="rounded-xl border border-[var(--line)] p-4"><div className="flex flex-wrap justify-between gap-2"><div><h3 className="font-mono font-semibold">{row.invoice_number}</h3><p className="mt-1 text-xs text-dim">{row.client_legal_name} · {row.transfer_reference} · {row.transfer_date}</p></div><strong className="tabular-nums">{money(row.total_ttc, row.currency, fr ? "fr" : "en")}</strong></div><button type="button" className="btn btn-ghost mt-3 px-3 py-1.5 text-xs" onClick={() => void download(`/api/operator/billing/invoices/${row.id}/proof`, `proof-${row.invoice_number}`)}>{fr ? "Télécharger le justificatif" : "Download receipt"}</button><label className={`${labelClass} mt-3 block`}>{fr ? "Motif (obligatoire en cas de rejet)" : "Reason (required when rejecting)"}<input className={inputClass} value={reasons[row.id] || ""} onChange={(event) => setReasons((previous) => ({ ...previous, [row.id]: event.target.value }))} placeholder={fr ? "Ex. Montant différent du relevé bancaire" : "e.g. Amount does not match bank statement"} /></label><div className="mt-3 flex flex-wrap gap-2"><button type="button" className="btn btn-primary" disabled={busyId === row.id} onClick={() => void decide(row.id, "verify")}>{fr ? "Confirmer le paiement" : "Verify payment"}</button><button type="button" className="btn btn-secondary" disabled={busyId === row.id || (reasons[row.id] || "").trim().length < 5} onClick={() => void decide(row.id, "reject")}>{fr ? "Rejeter le justificatif" : "Reject receipt"}</button></div></article>)}</div>}
  </div>;
}
