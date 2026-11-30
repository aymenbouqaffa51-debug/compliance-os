/**
 * `PaymentMethods` — the card vs. virement choice, with REAL network marks.
 *
 * WHY THE CHOICE IS TWO EQUAL PANELS, NOT A DROPDOWN
 * In Morocco a B2B buyer frequently CANNOT pay by card — the finance department pays by virement
 * and needs a proforma invoice with an ICE/RC to process it. A billing page that buries virement
 * behind a dropdown, or shows cards only, tells that buyer the product was not built for them.
 * So both are first-class and side by side.
 *
 * WHY THE MARKS ARE BRAND SVGs
 * A drawn approximation of the Visa or Mastercard mark is the one thing a payments page must not
 * ship: it reads as counterfeit. `BrandMark` renders the genuine vendor vector generated from
 * simple-icons. CMI (the Moroccan card switch) is NOT redistributable and is not in that corpus,
 * so it renders a neutral labelled chip rather than an invented logo.
 *
 * WHAT THIS COMPONENT DOES NOT DO
 * It does not render a card form. Card details are never entered into this application — Stripe
 * hosts the field, and the app only ever receives a redirect URL. A local "card number" input
 * would make this product PCI-scope for data it does not need.
 */
"use client";

import { BrandMark } from "@/components/brand/BrandMark";

export type PaymentMethodId = "card" | "virement";

const NETWORKS = ["visa", "mastercard", "amex", "cmi"] as const;

function NetworkRow() {
  return (
    <ul className="flex flex-wrap items-center gap-1.5" aria-label="Accepted card networks">
      {NETWORKS.map((n) => (
        <li
          key={n}
          className="flex h-6 items-center rounded-[3px] border border-line bg-[var(--surface)] px-1.5"
        >
          <BrandMark provider={n} size={n === "cmi" ? 16 : 18} mono={n === "cmi"} />
        </li>
      ))}
    </ul>
  );
}

export function PaymentMethods({
  value,
  onChange,
  cardAvailable,
  virementAvailable,
  stripeConfigured,
  disabled = false,
}: {
  value: PaymentMethodId;
  onChange: (m: PaymentMethodId) => void;
  /** Whether the plan can be bought by card at all (e.g. "on application" plans cannot). */
  cardAvailable: boolean;
  virementAvailable: boolean;
  /** Whether Stripe keys are present. A card panel with no provider is a dead end. */
  stripeConfigured: boolean;
  disabled?: boolean;
}) {
  const cardDisabled = disabled || !cardAvailable || !stripeConfigured;
  const virDisabled = disabled || !virementAvailable;

  return (
    <fieldset className="card mb-5" aria-labelledby="pay-method-title">
      <legend id="pay-method-title" className="px-1 text-[12px] font-semibold text-ink">
        Payment method
      </legend>
      <p className="mb-3 mt-1 text-[11.5px] leading-relaxed text-mute">
        Both routes settle in MAD and produce the same invoice. Choose the one your finance
        department can actually process.
      </p>

      <div className="grid gap-2.5 sm:grid-cols-2">
        {/* ---- CARD ---- */}
        <label
          className={[
            "relative flex cursor-pointer flex-col gap-2 rounded-[var(--radius-sm)] border px-3 py-3 transition",
            value === "card" && !cardDisabled
              ? "border-[var(--accent-border)] bg-[var(--accent-tint)]"
              : "border-line",
            cardDisabled ? "cursor-not-allowed opacity-55" : "hover:border-[var(--accent-border)]",
          ].join(" ")}
        >
          <span className="flex items-center gap-2">
            <input
              type="radio"
              name="payment-method"
              value="card"
              checked={value === "card"}
              disabled={cardDisabled}
              onChange={() => {
                onChange("card");
              }}
              className="mt-0.5"
            />
            <span className="text-[12.5px] font-medium text-ink">Card</span>
            <span className="flex items-center gap-1 text-[10.5px] text-mute">
              <BrandMark provider="stripe" size={13} /> secure checkout
            </span>
          </span>

          <NetworkRow />

          <span className="text-[10.5px] leading-relaxed text-mute">
            {!stripeConfigured
              ? "Card payment is not configured on this deployment. Ask finance to enable it, or pay by virement."
              : !cardAvailable
                ? "This plan is invoiced on application rather than sold by card."
                : "You are redirected to the payment provider; card details never touch this application."}
          </span>
        </label>

        {/* ---- VIREMENT ---- */}
        <label
          className={[
            "relative flex cursor-pointer flex-col gap-2 rounded-[var(--radius-sm)] border px-3 py-3 transition",
            value === "virement" && !virDisabled
              ? "border-[var(--accent-border)] bg-[var(--accent-tint)]"
              : "border-line",
            virDisabled ? "cursor-not-allowed opacity-55" : "hover:border-[var(--accent-border)]",
          ].join(" ")}
        >
          <span className="flex items-center gap-2">
            <input
              type="radio"
              name="payment-method"
              value="virement"
              checked={value === "virement"}
              disabled={virDisabled}
              onChange={() => {
                onChange("virement");
              }}
              className="mt-0.5"
            />
            <span className="text-[12.5px] font-medium text-ink">Virement bancaire</span>
            <BrandMark provider="virement" size={16} mono />
          </span>

          <span className="text-[10.5px] leading-relaxed text-mute">
            Proforma invoice with ICE, RC and IF, payable by RIB/IBAN. Upload the transfer receipt
            and finance verifies it. The standard route for a Moroccan company.
          </span>
        </label>
      </div>

    </fieldset>
  );
}
