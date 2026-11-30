"use client";

/**
 * Plans & billing — the commercial page.
 *
 * WHAT THIS PAGE HAS TO BE HONEST ABOUT
 * Three things are true at once on a deployment like this one, and the page says
 * all three rather than picking the flattering one:
 *
 *   1. PRICES COME FROM THE API, ALWAYS. `lib/api.ts` holds no price. Every
 *      amount rendered here is a field `/api/billing/plans` returned, formatted
 *      with the active locale's number rules and always carrying its currency.
 *      A quote that disagrees with the invoice is a support call, so there is
 *      exactly one source for both.
 *
 *   2. PAYMENTS MAY NOT BE WIRED. When the checkout call comes back with
 *      `configured: false` the page must not offer a redirect: it says so and
 *      points at the invoice-request flow, which is the path that actually
 *      works. A greyed-out button with no explanation is worse than a sentence,
 *      and an invented checkout URL is worse than both.
 *
 *   3. THE REQUEST FLOW IS THE COMMERCIAL PATH. A workspace admin files a plan
 *      request, the billing desk answers with an invoice. That is a real,
 *      persisted record (`POST/GET /api/billing/invoice-requests`) and its
 *      history is on this page, so the buyer can see what was asked for and
 *      where it stands.
 *
 * WHAT IS AND IS NOT METERED
 * Client workspaces and frameworks assessed count against the plan; evidence
 * records and assessments are counted but never capped, because they are the
 * record. The usage panel distinguishes the two from `limit === 0` rather than
 * inventing a percentage for an unlimited metric.
 *
 * DATA VERSUS COPY
 * Plan names, taglines, feature lists, prices, enum values and currency codes
 * are DATA from the API and are rendered as-is. Everything the product itself
 * says — headings, labels, states, errors, toasts — comes from
 * `lib/messages/business.ts` (`billing.*`) in both EN and FR, which the message
 * module type makes a compile error to omit.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { BankTransferBilling } from "@/components/billing/BankTransferBilling";
import { Empty } from "@/components/ui/Empty";
import { useI18n } from "@/lib/locale";
import {
  apiClient,
  ApiError,
  type BillingCheckout,
  type BillingPlan,
  type BillingPlans,
  type BillingPortal,
  type BillingSubscription,
  type BillingUsage,
  type InvoiceRequest,
  type InvoiceRequestCycle,
  type InvoiceRequestDeployment,
  type InvoiceRequestInput,
  type InvoiceRequestPlanTier,
  type InvoiceRequestStatus,
} from "@/lib/api";
import {
  IconAlert,
  IconArrowUpRight,
  IconCheck,
  IconCheckCircle,
  IconClose,
  IconCloud,
  IconReceipt,
  IconRefresh,
  IconServer,
  IconShield,
} from "@/components/ui/Icons";

/** The interval selector speaks the API's checkout vocabulary (`month`/`year`). */
type Interval = "month" | "year";

/**
 * A plan id -> the tier enum an invoice request may carry.
 *
 * The catalogue is allowed to publish more plans than the three commercial
 * tiers the request contract accepts (`starter | growth | enterprise`), so the
 * mapping is explicit and greppable rather than inferred from a price. `scale`
 * and `sovereign` are invoiced at the enterprise tier: they are the same
 * commercial motion, quoted per scope.
 */
const TIER_BY_PLAN_ID: Record<string, InvoiceRequestPlanTier> = {
  starter: "starter",
  growth: "growth",
  scale: "enterprise",
  sovereign: "enterprise",
};

const TIER_ORDER: InvoiceRequestPlanTier[] = ["starter", "growth", "enterprise"];

/** Status -> token treatment. Fill tokens for the tint, -text tokens for the word. */
const STATUS_TONE: Record<InvoiceRequestStatus, string> = {
  pending_review: "bg-[var(--warn-soft)] text-[var(--warn)] border-[var(--warn-border)]",
  invoiced: "bg-[var(--info-soft)] text-[var(--info)] border-[var(--info-border)]",
  active: "bg-[var(--ok-soft)] text-[var(--ok)] border-[var(--ok-border)]",
  declined: "bg-[var(--bad-soft)] text-[var(--bad)] border-[var(--bad-border)]",
};

/** Human labels for the status enum. The enum itself stays a datum. */
const STATUS_LABEL_KEY: Record<InvoiceRequestStatus, string> = {
  pending_review: "billing.status.pending_review",
  invoiced: "billing.status.invoiced",
  active: "billing.status.active",
  declined: "billing.status.declined",
};

/**
 * Capability rows for the comparison matrix.
 *
 * Every row is DERIVED from what each plan's own `features` (and
 * `framework_note`) text says — the patterns below are matched against that
 * payload, never against a marketing assumption held here. A row that no plan
 * matches is dropped before render, so the matrix cannot claim a capability the
 * price list never mentions. Numeric limits (frameworks, clients, seats) come
 * straight from the plan's own fields.
 */
const CAPABILITIES: { labelKey: string; patterns: RegExp[] }[] = [
  { labelKey: "billing.matrix.row.evidence", patterns: [/evidence register/] },
  { labelKey: "billing.matrix.row.hashChain", patterns: [/hash-chained/, /activity log/] },
  { labelKey: "billing.matrix.row.questionnaire", patterns: [/questionnaire/] },
  { labelKey: "billing.matrix.row.monitoring", patterns: [/continuous monitoring/] },
  { labelKey: "billing.matrix.row.policies", patterns: [/policy publishing/] },
  { labelKey: "billing.matrix.row.auditor", patterns: [/auditor share links/] },
  { labelKey: "billing.matrix.row.gaps", patterns: [/owner and a due date/] },
  { labelKey: "billing.matrix.row.api", patterns: [/api access/] },
  { labelKey: "billing.matrix.row.assessment", patterns: [/assessment per year/] },
  { labelKey: "billing.matrix.row.residency", patterns: [/data residency/] },
  { labelKey: "billing.matrix.row.namedAssessor", patterns: [/named assessor/] },
  { labelKey: "billing.matrix.row.dora", patterns: [/dora and nis 2/] },
  { labelKey: "billing.matrix.row.export", patterns: [/export on demand/] },
  { labelKey: "billing.matrix.row.customControls", patterns: [/own internal control sets/, /own control sets/] },
];

/** Deliberately loose: the server is the authority, this only spares a round trip. */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

type Toast = { id: number; tone: "ok" | "bad"; message: string };

type Draft = {
  email: string;
  company: string;
  tier: InvoiceRequestPlanTier;
  cycle: InvoiceRequestCycle;
  notes: string;
};

type FieldErrors = { email?: string; company?: string; form?: string };

/* ─────────────────────────────────────────────────────────────────── page */

/** Stripe statuses that mean a renewal charge did not succeed.
 *
 *  `unpaid` is included because Stripe reaches it AFTER retries are exhausted -- the invoice is
 *  still open and the account is still usable, which is precisely when a customer needs to be
 *  told. `incomplete` is excluded on purpose: it is a checkout that was never finished, so
 *  there is nothing to dun for. */
const DUNNING_STATUSES = ["past_due", "unpaid"];

function isDunning(status: string): boolean {
  return DUNNING_STATUSES.includes((status || "").toLowerCase());
}

export default function BillingPage() {
  const { t, d, n, locale } = useI18n();

  const [plans, setPlans] = useState<BillingPlans | null>(null);
  const [subscription, setSubscription] = useState<BillingSubscription | null>(null);
  const [usage, setUsage] = useState<BillingUsage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [interval, setInterval] = useState<Interval>("month");
  /**
   * The deployment model, held at PAGE level rather than inside the draft.
   *
   * It is chosen by the segmented control at the top of the page, before any
   * dialog exists, and it has to reach the request body: keeping it in the draft
   * would let `openDialog` reset it to the default and quietly file a
   * self-hosted quote as hosted SaaS. The dialog's own select writes back here
   * for the same reason, in the other direction.
   */
  const [deployment, setDeployment] = useState<InvoiceRequestDeployment>("hosted_saas");
  const [checkingOut, setCheckingOut] = useState<string>("");
  const [checkout, setCheckout] = useState<BillingCheckout | null>(null);
  const [checkoutError, setCheckoutError] = useState("");
  const [portalBusy, setPortalBusy] = useState(false);
  const [portalMsg, setPortalMsg] = useState("");

  // ── identity: who may file a request ───────────────────────────────────────
  const [me, setMe] = useState<{ email: string; role: string; tenant_name: string } | null>(null);

  // ── invoice requests ──────────────────────────────────────────────────────
  const [requests, setRequests] = useState<InvoiceRequest[]>([]);
  const [requestsLoading, setRequestsLoading] = useState(true);
  const [requestsError, setRequestsError] = useState("");

  // ── the request dialog ────────────────────────────────────────────────────
  const [dialogPlan, setDialogPlan] = useState<BillingPlan | null>(null);
  const [draft, setDraft] = useState<Draft>({
    email: "",
    company: "",
    tier: "growth",
    cycle: "monthly",
    notes: "",
  });
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [submitting, setSubmitting] = useState(false);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);

  // ── toasts ────────────────────────────────────────────────────────────────
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastSeq = useRef(0);
  const toastTimers = useRef<number[]>([]);

  const pushToast = useCallback((tone: Toast["tone"], message: string) => {
    toastSeq.current += 1;
    const id = toastSeq.current;
    setToasts((prev) => [...prev.slice(-2), { id, tone, message }]);
    if (tone === "ok") {
      const timer = window.setTimeout(() => {
        setToasts((prev) => prev.filter((x) => x.id !== id));
      }, 7000);
      toastTimers.current.push(timer);
    }
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((x) => x.id !== id));
  }, []);

  useEffect(
    () => () => {
      toastTimers.current.forEach((timer) => window.clearTimeout(timer));
      toastTimers.current = [];
    },
    [],
  );

  /**
   * The tenant role, not the workspace role, is what the invoice-request routes
   * gate on: they are tenant-level endpoints (no `client_id` in the path), so
   * the server checks `platform_admin` / `client_admin`. Deriving the page's
   * permission from the same fact keeps the table from being hidden from a user
   * the API would happily answer.
   */
  const tenantAdmin = !!me && ["platform_admin", "client_admin"].includes(me.role);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [p, s, u] = await Promise.all([
        apiClient.billingPlans(),
        apiClient.billingSubscription(),
        apiClient.billingUsage(),
      ]);
      setPlans(p);
      setSubscription(s);
      setUsage(u);
      if (s.interval === "year") setInterval("year");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  const loadRequests = useCallback(async () => {
    setRequestsLoading(true);
    setRequestsError("");
    try {
      const rows = await apiClient.billingInvoiceRequests();
      // Newest first is the server's contract; sorting again here is a belt for
      // a deployment that answers an older build.
      setRequests(
        [...rows].sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : 0)),
      );
    } catch (e) {
      setRequestsError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setRequestsLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Identity is loaded once. A failure is not fatal: the page still renders the
  // plan list, and the request section says what it cannot determine.
  useEffect(() => {
    let current = true;
    apiClient
      .me()
      .then((profile) => {
        if (!current) return;
        setMe({ email: profile.email, role: profile.role, tenant_name: profile.tenant_name });
      })
      .catch(() => {
        if (current) setMe(null);
      });
    return () => {
      current = false;
    };
  }, []);

  useEffect(() => {
    if (tenantAdmin) void loadRequests();
    else setRequestsLoading(false);
  }, [tenantAdmin, loadRequests]);

  const currentPlanId = subscription?.plan || "";

  /**
   * Amount + currency, formatted for the active locale.
   *
   * The currency code is spelled out rather than replaced by a symbol: `2 900 DH`
   * is ambiguous across regions, and a quote is a document.
   */
  const money = useCallback(
    (amount: number, currency: "MAD" | "EUR") => `${n(amount)} ${currency}`,
    [n],
  );

  const perLabel = interval === "year" ? t("billing.plan.perYear") : t("billing.plan.perMonth");

  const amountFor = useCallback(
    (plan: BillingPlan) => (interval === "year" ? plan.price_mad_annual : plan.price_mad),
    [interval],
  );

  const eurFor = useCallback(
    (plan: BillingPlan) => (interval === "year" ? plan.price_eur_annual : plan.price_eur),
    [interval],
  );

  const withVatFor = useCallback(
    (plan: BillingPlan) =>
      interval === "year" ? plan.price_mad_annual_with_vat : plan.price_mad_with_vat,
    [interval],
  );

  /**
   * Which commercial tier an invoice request for this plan is filed under.
   *
   * Explicit ids first. Anything else is inferred from the plan's own rank in
   * the price-ascending list the API returns, which is the only fact available
   * for a catalogue entry this build has never seen — and the requester can
   * change the select in the dialog, so the inference never silently decides.
   */
  const tierFor = useCallback(
    (plan: BillingPlan): InvoiceRequestPlanTier => {
      const explicit = TIER_BY_PLAN_ID[plan.id];
      if (explicit) return explicit;
      const sorted = (plans?.plans || []).slice().sort((a, b) => a.price_mad - b.price_mad);
      const rank = sorted.findIndex((p) => p.id === plan.id);
      if (rank <= 0) return "starter";
      if (rank === 1) return "growth";
      return "enterprise";
    },
    [plans],
  );

  async function choose(plan: BillingPlan) {
    setCheckingOut(plan.id);
    setCheckoutError("");
    setCheckout(null);
    try {
      const out = await apiClient.billingCheckout(plan.id, interval);
      setCheckout(out);
      // When a real provider URL comes back, follow it: that is the checkout.
      if (out.configured && out.checkout_url) {
        window.location.href = out.checkout_url;
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setCheckoutError(t("billing.request.error.forbidden"));
      } else {
        setCheckoutError(e instanceof Error ? e.message : t("billing.checkout.error"));
      }
    } finally {
      setCheckingOut("");
    }
  }

  async function openPortal() {
    setPortalBusy(true);
    setPortalMsg("");
    try {
      const out: BillingPortal = await apiClient.billingPortal();
      if (out.configured && out.portal_url) {
        window.location.href = out.portal_url;
        return;
      }
      setPortalMsg(out.message || t("billing.portal.notConfigured"));
    } catch (e) {
      setPortalMsg(e instanceof Error ? e.message : t("billing.portal.error"));
    } finally {
      setPortalBusy(false);
    }
  }

  /**
   * Invoice-request mailto.
   *
   * Built from the same numbers the page displays, so the request cannot quote a
   * price the page does not show.
   */
  function invoiceHref(plan: BillingPlan): string {
    const amount = amountFor(plan);
    const withVat = withVatFor(plan);
    const rate = plans?.vat_rate_pct ?? 0;
    const subject = t("billing.invoice.subject", {
      plan: plan.name,
      interval:
        interval === "year" ? t("billing.invoice.annual") : t("billing.invoice.monthly"),
    });
    const body = [
      t("billing.invoice.intro", {
        plan: plan.name,
        interval:
          interval === "year" ? t("billing.invoice.annual") : t("billing.invoice.monthly"),
      }),
      "",
      t("billing.invoice.plan", { plan: plan.name }),
      t("billing.invoice.interval", {
        interval:
          interval === "year" ? t("billing.invoice.annual") : t("billing.invoice.monthly"),
      }),
      t("billing.invoice.amount", { amount: n(amount) }),
      t("billing.invoice.withVat", { rate, amount: n(withVat) }),
      "",
      t("billing.invoice.entity"),
      t("billing.invoice.vat"),
    ].join("\n");
    return `mailto:?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  }

  const sortedPlans = useMemo(
    () => (plans?.plans || []).slice().sort((a, b) => a.price_mad - b.price_mad),
    [plans],
  );

  /* ── the comparison matrix ──────────────────────────────────────────────── */

  const haystack = useCallback((plan: BillingPlan) => {
    // Only the plan's own published strings: its feature list and its framework
    // note. Nothing from this file is allowed to add a claim.
    return `${plan.features.join(" ")} ${plan.framework_note || ""}`.toLowerCase();
  }, []);

  const matchesCapability = useCallback(
    (plan: BillingPlan, patterns: RegExp[]) => {
      const hay = haystack(plan);
      return patterns.some((re) => re.test(hay));
    },
    [haystack],
  );

  /**
   * The plans a tier stands on top of.
   *
   * TWO SOURCES, BOTH IN THE PAYLOAD
   *   a) the plan's own text, when it says so — Growth reads "Everything in
   *      Starter, without the single-framework ceiling", which names its base
   *      explicitly;
   *   b) price rank. A subscription ladder is cumulative by construction: a
   *      plan priced above another grants at least what that plan grants. That
   *      is a derivation RULE, and it is stated to the reader in the matrix
   *      lead rather than applied invisibly, because the price list does not
   *      repeat every lower inclusion in every higher tier's marketing copy.
   *
   * Without (b) the matrix would show Scale with fewer cells marked than
   * Growth, which is the opposite of what the ladder means; with (b) hidden,
   * the matrix would be claiming things the API never said. Stating the rule is
   * the only reading that is both correct and honest.
   */
  const inheritsFrom = useCallback((plan: BillingPlan, all: BillingPlan[]) => {
    const hay = plan.features.join(" ").toLowerCase();
    return all.filter((other) => {
      if (other.id === plan.id) return false;
      if (hay.includes(`everything in ${other.name.toLowerCase()}`)) return true;
      return other.price_mad < plan.price_mad;
    });
  }, []);

  const matrixRows = useMemo(() => {
    const all = sortedPlans;
    if (all.length === 0) return [];
    const caps = CAPABILITIES.filter((cap) =>
      all.some((plan) => {
        if (matchesCapability(plan, cap.patterns)) return true;
        return inheritsFrom(plan, all).some((base) => matchesCapability(base, cap.patterns));
      }),
    ).map((cap) => ({ kind: "capability" as const, labelKey: cap.labelKey, patterns: cap.patterns }));
    return caps;
  }, [sortedPlans, matchesCapability, inheritsFrom]);

  /**
   * `named` — the plan's own inclusion list says it.
   * `inherited` — it holds it by standing on a lower tier.
   * `absent` — neither, so the cell is a dash and the reader is told to confirm.
   */
  const cellState = useCallback(
    (plan: BillingPlan, patterns: RegExp[]): "named" | "inherited" | "absent" => {
      if (matchesCapability(plan, patterns)) return "named";
      const viaBase = inheritsFrom(plan, sortedPlans).some((base) =>
        matchesCapability(base, patterns),
      );
      return viaBase ? "inherited" : "absent";
    },
    [matchesCapability, inheritsFrom, sortedPlans],
  );

  /* ── the request dialog ─────────────────────────────────────────────────── */

  const closeDialog = useCallback(() => {
    setDialogPlan(null);
    setFieldErrors({});
    setSubmitting(false);
    // Return focus where it came from, so a keyboard user is not dropped at the
    // top of the document after closing.
    const trigger = triggerRef.current;
    triggerRef.current = null;
    if (trigger && typeof trigger.focus === "function") {
      window.setTimeout(() => trigger.focus(), 0);
    }
  }, []);

  const openDialog = useCallback(
    (plan: BillingPlan) => {
      // The click handler already captured the clicked control, which is the
      // reliable trigger on every browser (Safari does not focus a button on
      // click, so `document.activeElement` there is <body>).
      if (!triggerRef.current) {
        const active = document.activeElement as HTMLElement | null;
        triggerRef.current = active && active !== document.body ? active : null;
      }
      setDraft({
        email: me?.email || "",
        company: me?.tenant_name || "",
        tier: tierFor(plan),
        cycle: interval === "year" ? "annual" : "monthly",
        notes: "",
      });
      setFieldErrors({});
      setDialogPlan(plan);
    },
    [interval, me, tierFor],
  );

  // Focus the dialog itself on open: it carries `aria-labelledby`, so the title
  // and description are announced before any control. The first field is
  // pre-filled, and landing focus inside a pre-filled input invites overwriting
  // it; Tab reaches it in one keystroke.
  useEffect(() => {
    if (!dialogPlan) return;
    const panel = dialogRef.current;
    if (panel) panel.focus();
  }, [dialogPlan]);

  // Background scroll lock, restored to whatever it was (a drawer elsewhere on
  // the page may have set it).
  useEffect(() => {
    if (!dialogPlan) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previous;
    };
  }, [dialogPlan]);

  // Escape closes; Tab is trapped inside the dialog so the page behind cannot
  // steal focus. Both are bound to the document because focus can be anywhere in
  // the panel when the key is pressed.
  useEffect(() => {
    if (!dialogPlan) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        // A request in flight is not abandoned by a stray Escape: the browser
        // would drop the response and the user would not know if it was filed.
        if (!submitting) {
          event.preventDefault();
          closeDialog();
        }
        return;
      }
      if (event.key !== "Tab") return;
      const panel = dialogRef.current;
      if (!panel) return;
      const focusable = Array.from(
        panel.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [dialogPlan, submitting, closeDialog]);

  function validateDraft(value: Draft): FieldErrors {
    const errors: FieldErrors = {};
    if (!EMAIL_RE.test(value.email.trim())) errors.email = t("billing.request.error.email");
    if (value.company.trim().length === 0) errors.company = t("billing.request.error.company");
    return errors;
  }

  async function submitRequest(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    const errors = validateDraft(draft);
    setFieldErrors(errors);
    if (errors.email || errors.company) {
      // Send focus to the first invalid control so the announced error has a
      // target the user can act on.
      const id = errors.email ? "billing-request-email" : "billing-request-company";
      document.getElementById(id)?.focus();
      return;
    }

    const body: InvoiceRequestInput = {
      contact_email: draft.email.trim(),
      company_name: draft.company.trim(),
      plan_tier: draft.tier,
      // Read from the page-level state: the segmented control and the dialog's
      // select both write it, so this is the single value the request carries.
      deployment_model: deployment,
      billing_cycle: draft.cycle,
      notes: draft.notes.trim() ? draft.notes.trim() : undefined,
    };

    setSubmitting(true);
    try {
      const created = await apiClient.billingInvoiceRequest(body);
      // Show the row immediately, then reconcile with the server's own list so
      // ordering and any field the server normalised are authoritative.
      setRequests((prev) => [created, ...prev.filter((row) => row.id !== created.id)]);
      pushToast("ok", t("billing.request.success"));
      closeDialog();
      void loadRequests();
    } catch (e) {
      if (e instanceof ApiError) {
        if (e.status === 403) {
          setFieldErrors({ form: t("billing.request.error.forbidden") });
        } else if (e.status === 422) {
          setFieldErrors({ form: t("billing.request.error.validation", { detail: e.message }) });
        } else if (e.status === 401) {
          setFieldErrors({ form: t("billing.error.body", { error: e.message }) });
        } else {
          setFieldErrors({ form: t("billing.request.error.generic", { detail: e.message }) });
        }
        pushToast("bad", t("billing.request.error.generic", { detail: e.message }));
      } else {
        // fetch() itself failed: no status, so this is a network path. The submit
        // button is re-enabled by the finally block, which is what makes it
        // retryable.
        setFieldErrors({ form: t("billing.request.error.network") });
        pushToast("bad", t("billing.request.error.network"));
      }
    } finally {
      setSubmitting(false);
    }
  }

  /* ────────────────────────────────────────────────────────────── render */

  if (loading) {
    return (
      <AppShell>
        <div className="shell py-7">
          <div className="shimmer h-3 w-40 rounded" />
          <div className="shimmer mt-3 h-8 w-72 rounded" />
          <div className="mt-6 grid gap-3 lg:grid-cols-3">
            {Array.from({ length: 3 }).map((_, i) => (
              <div key={i} className="shimmer h-[300px] rounded-[var(--radius)]" />
            ))}
          </div>
        </div>
      </AppShell>
    );
  }

  if (error) {
    return (
      <AppShell>
        <div className="shell py-10">
          <Empty
            icon={<IconAlert size={22} />}
            title={t("billing.error.title")}
            body={t("billing.error.body", { error })}
            action={
              <div className="flex flex-wrap items-center justify-center gap-2">
                <button type="button" onClick={() => void load()} className="btn btn-primary">
                  {t("billing.error.retry")}
                </button>
                <Link href="/dashboard" className="btn btn-ghost">
                  {t("billing.error.back")}
                </Link>
              </div>
            }
          />
        </div>
      </AppShell>
    );
  }

  const currentTier = sortedPlans.find((p) => p.id === currentPlanId);
  const vatRate = plans?.vat_rate_pct ?? 0;
  const cardColumns = sortedPlans.length >= 4 ? "xl:grid-cols-4" : "lg:grid-cols-3";

  return (
    <AppShell>
      <div className="shell py-7">
        {/* ── header ─────────────────────────────────────────────────────── */}
        <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="eyebrow">{t("billing.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("billing.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">
              {t("billing.lead")}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void load()}
              className="btn btn-ghost"
              aria-label={t("common.refresh")}
            >
              <IconRefresh size={14} />
              <span>{t("common.refresh")}</span>
            </button>
            <button
              type="button"
              onClick={() => void openPortal()}
              className="btn btn-ghost"
              disabled={portalBusy}
            >
              {portalBusy ? t("billing.portal.preparing") : t("billing.portal")}
            </button>
          </div>
        </header>

        {(tenantAdmin || me?.role === "superadmin") && plans && (
          <BankTransferBilling plans={sortedPlans} role={me?.role || ""} />
        )}

        {/* ── DUNNING ──────────────────────────────────────────────────────────────
            A PAST-DUE SUBSCRIPTION IS NOT A BILLING DETAIL. Stripe reports `past_due` and
            `unpaid` when a renewal charge failed; the card is usually still valid, and the
            customer simply has not seen an email. Saying so HERE, with the portal one click
            away, is what recovers the payment.

            Silence is worse than the banner: a customer whose card expired keeps working until
            the plan lapses, then loses access with no explanation. And if the status is
            `past_due` while the page shows nothing wrong, the page is lying about the account.

            `role="alert"` because this is a time-sensitive state change rather than a
            confirmation, and it is announced on load instead of being scrolled past. */}
        {subscription && isDunning(subscription.status) && (
          <div
            role="alert"
            className="card mb-4 border-[var(--bad-border)] bg-[var(--bad-soft)]"
          >
            <p className="text-[12.5px] font-medium text-bad">
              {t("billing.dunning.title")}
            </p>
            <p className="mt-1 text-[11.5px] leading-relaxed text-dim">
              {t("billing.dunning.body")}
            </p>
            <div className="mt-2.5 flex flex-wrap items-center gap-2">
              <button
                type="button"
                className="btn btn-primary"
                disabled={portalBusy}
                onClick={() => void openPortal()}
              >
                {portalBusy ? t("billing.portal.preparing") : t("billing.dunning.action")}
              </button>
              {/* The portal is the ONLY correct place to fix a card: this app never sees or
                  stores payment details, so a "retry payment" button here would have nothing
                  to charge. */}
              <span className="text-[11px] text-mute">{t("billing.dunning.hint")}</span>
            </div>
          </div>
        )}

        {portalMsg && (
          <div className="card mb-4 border-warn-soft animate-in" role="status">
            <p className="text-[12.5px] leading-relaxed text-warn">{portalMsg}</p>
          </div>
        )}

        {/* ── current plan + usage ───────────────────────────────────────── */}
        {subscription && (
          <section className="card mb-5" aria-labelledby="billing-sub-title">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 id="billing-sub-title" className="panel-title">
                  {t("billing.subscription.title")}
                </h2>
                <p className="mt-1.5 flex flex-wrap items-baseline gap-2 text-[17px] font-semibold tracking-tight text-[var(--text)]">
                  {subscription.plan_name}
                  <span className="pill border-line bg-tint-4 text-[10px] font-medium text-dim">
                    {t("billing.tier.mapped", {
                      tier: t(`billing.tier.${TIER_BY_PLAN_ID[subscription.plan] || "growth"}`),
                    })}
                  </span>
                </p>
                <p className="mt-1 text-[12px] text-dim">
                  {t("billing.subscription.perMonth", {
                    amount: n(subscription.amount_mad),
                    withVat: n(subscription.amount_mad_with_vat),
                  })}
                  <span className="ms-2 text-mute">
                    (≈ {money(subscription.amount_eur, "EUR")})
                  </span>
                </p>
              </div>
              <span
                className={`pill text-[10.5px] ${
                  subscription.status === "trialing"
                    ? "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--warn)]"
                    : "border-ok-soft bg-ok-soft text-ok"
                }`}
              >
                {t(`billing.sub.status.${subscription.status}`)}
              </span>
            </div>

            <dl className="mt-4 grid gap-3 border-t border-line pt-3.5 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <dt className="text-[10px] uppercase tracking-[.11em] text-mute">
                  {t("billing.subscription.seats")}
                </dt>
                <dd className="mt-0.5 text-[13px] tabular-nums text-[var(--text)]">
                  {n(subscription.seats_used)}
                  {subscription.seats_included > 0
                    ? ` / ${n(subscription.seats_included)}`
                    : ` / ${t("billing.plan.unlimited")}`}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-[.11em] text-mute">
                  {t("billing.subscription.clients")}
                </dt>
                <dd className="mt-0.5 text-[13px] tabular-nums text-[var(--text)]">
                  {subscription.clients_included > 0
                    ? n(subscription.clients_included)
                    : t("billing.plan.unlimited")}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-[.11em] text-mute">
                  {t("billing.subscription.frameworks")}
                </dt>
                <dd className="mt-0.5 text-[13px] tabular-nums text-[var(--text)]">
                  {subscription.frameworks_included > 0
                    ? n(subscription.frameworks_included)
                    : t("billing.plan.unlimited")}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-[.11em] text-mute">
                  {subscription.trial_ends_at
                    ? t("billing.subscription.trialEnds")
                    : t("billing.subscription.renewal")}
                </dt>
                <dd className="mt-0.5 text-[13px] tabular-nums text-[var(--text)]">
                  {d(subscription.trial_ends_at || subscription.renewal_date)}
                </dd>
              </div>
            </dl>

            {usage && (
              <div className="mt-4 border-t border-line pt-3.5">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="panel-title">{t("billing.usage.title")}</h3>
                  <span className="text-[11px] text-mute">
                    {t("billing.usage.onPlan", { plan: usage.plan_name })}
                  </span>
                </div>
                <ul className="mt-2.5 grid gap-x-6 gap-y-2.5 sm:grid-cols-2">
                  {usage.metrics.map((m) => {
                    const unmetered = m.limit === 0;
                    const pct = m.pct;
                    const tone =
                      pct === null
                        ? "var(--accent)"
                        : pct >= 100
                          ? "var(--bad)"
                          : pct >= 80
                            ? "var(--warn)"
                            : "var(--ok)";
                    return (
                      <li key={m.key}>
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <span className="text-[12.5px] text-[var(--text)]">{m.label}</span>
                          <span className="text-[11.5px] tabular-nums text-mute">
                            {n(m.used)}
                            {unmetered ? (
                              <span className="ms-1">· {t("billing.usage.none")}</span>
                            ) : (
                              <span className="ms-1">/ {n(m.limit)}</span>
                            )}
                          </span>
                        </div>
                        {/* Unmetered metrics get no bar: a percentage of nothing is
                            not information. */}
                        {!unmetered && (
                          <>
                            <div className="track mt-1 h-1.5">
                              <span
                                style={{
                                  width: `${Math.max(
                                    Math.min(pct ?? 0, 100),
                                    (pct ?? 0) > 0 ? 2 : 0,
                                  )}%`,
                                  background: tone,
                                }}
                              />
                            </div>
                            {pct !== null && pct >= 100 && (
                              <p className="mt-1 text-[10.5px] text-bad">
                                {t("billing.usage.atCeiling", { metric: m.label })}
                              </p>
                            )}
                            {pct !== null && pct >= 80 && pct < 100 && (
                              <p className="mt-1 text-[10.5px] text-warn">
                                {t("billing.usage.above80")}
                              </p>
                            )}
                          </>
                        )}
                      </li>
                    );
                  })}
                </ul>
                {usage.note && (
                  <p className="mt-2.5 text-[11px] leading-relaxed text-mute">{usage.note}</p>
                )}
              </div>
            )}

            {subscription.note && (
              <p className="mt-3 border-t border-line pt-2.5 text-[11px] leading-relaxed text-mute">
                {subscription.note}
              </p>
            )}
            {subscription.tax_note && (
              <p className="mt-1 text-[11px] leading-relaxed text-mute">{subscription.tax_note}</p>
            )}
          </section>
        )}

        {/* ── commercial controls: deployment model + cycle ─────────────── */}
        <section className="mb-4" aria-labelledby="billing-controls-title">
          <div className="mb-2.5">
            <h2
              id="billing-controls-title"
              className="text-[15px] font-semibold tracking-tight text-[var(--text)]"
            >
              {t("billing.tiers.title")}
            </h2>
            <p className="mt-1 max-w-3xl text-[11.5px] leading-relaxed text-mute">
              {t("billing.tiers.lead")}
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            {/* aria-describedby points at the terms note below, so a screen
                reader user hears the same explanation a sighted user reads
                instead of an unlabelled pair of buttons. */}
            <div
              role="radiogroup"
              aria-labelledby="billing-deployment-label"
              aria-describedby="billing-deployment-note"
              className="flex flex-wrap items-center gap-2"
            >
              <span
                id="billing-deployment-label"
                className="me-1 text-[11px] uppercase tracking-[.11em] text-mute"
              >
                {t("billing.deployment.title")}
              </span>
              <div className="inline-flex rounded-full border border-line bg-[var(--surface)] p-0.5">
                {(
                  [
                    { value: "hosted_saas" as const, labelKey: "billing.deployment.hosted", Icon: IconCloud },
                    { value: "self_hosted" as const, labelKey: "billing.deployment.selfHosted", Icon: IconServer },
                  ]
                ).map(({ value, labelKey, Icon }) => {
                  const active = deployment === value;
                  return (
                    <button
                      key={value}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      onClick={() => setDeployment(value)}
                      className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 text-[12px] transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] ${
                        active
                          ? "bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                          : "text-dim hover:text-[var(--text)]"
                      }`}
                    >
                      <Icon size={13} />
                      {t(labelKey)}
                    </button>
                  );
                })}
              </div>
            </div>

            <div
              className="flex items-center gap-1"
              role="group"
              aria-label={t("billing.interval.title")}
            >
              <span className="me-1 text-[11px] uppercase tracking-[.11em] text-mute">
                {t("billing.interval.title")}
              </span>
              {(["month", "year"] as Interval[]).map((v) => (
                <button
                  key={v}
                  type="button"
                  onClick={() => {
                    setInterval(v);
                    setCheckout(null);
                    setDraft((prev) => ({ ...prev, cycle: v === "year" ? "annual" : "monthly" }));
                  }}
                  aria-pressed={interval === v}
                  className={`rounded-full border px-3 py-1.5 text-[12px] transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)] ${
                    interval === v
                      ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                      : "border-line text-dim hover:text-[var(--text)]"
                  }`}
                >
                  {v === "month" ? t("billing.interval.month") : t("billing.interval.year")}
                </button>
              ))}
              {interval === "month" && (
                <span className="ms-1 hidden text-[11px] text-mute sm:inline">
                  {t("billing.interval.monthlyHint")}
                </span>
              )}
            </div>
          </div>

          {/* The toggle has to change what the page says, or it is decoration:
              this sentence states the terms of the model actually selected. */}
          <p
            id="billing-deployment-note"
            className="mt-2.5 flex items-start gap-2 rounded-[10px] border border-line bg-tint-1 px-3 py-2.5 text-[11.5px] leading-relaxed text-dim"
            aria-live="polite"
          >
            {deployment === "hosted_saas" ? (
              <IconCloud size={14} className="mt-0.5 shrink-0 text-[var(--accent-soft-text)]" />
            ) : (
              <IconServer size={14} className="mt-0.5 shrink-0 text-[var(--accent-soft-text)]" />
            )}
            <span>
              {deployment === "hosted_saas"
                ? t("billing.deployment.hostedNote")
                : t("billing.deployment.selfHostedNote")}
            </span>
          </p>
        </section>

        {/* ── tier cards ────────────────────────────────────────────────── */}
        {sortedPlans.length === 0 ? (
          <Empty
            icon={<IconShield size={22} />}
            title={t("billing.empty.title")}
            body={t("billing.empty.body")}
          />
        ) : (
          <div id="billing-plans" className={`grid gap-3 md:grid-cols-2 ${cardColumns}`}>
            {sortedPlans.map((plan) => {
              const isCurrent = plan.id === currentPlanId;
              const amount = amountFor(plan);
              const amountWithVat = withVatFor(plan);
              const eur = eurFor(plan);
              const tier = tierFor(plan);
              return (
                <section
                  key={plan.id}
                  className={`card flex flex-col ${
                    plan.highlighted ? "border-[var(--accent-border)] shadow-[var(--shadow-2)]" : ""
                  }`}
                  aria-labelledby={`plan-${plan.id}`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3
                        id={`plan-${plan.id}`}
                        className="text-[15px] font-semibold tracking-tight text-[var(--text)]"
                      >
                        {plan.name}
                      </h3>
                      <p className="mt-1 text-[11.5px] leading-relaxed text-mute">{plan.tagline}</p>
                    </div>
                    <div className="flex shrink-0 flex-col items-end gap-1">
                      {isCurrent ? (
                        <span className="pill border-ok-soft bg-ok-soft text-[10px] text-ok">
                          {t("billing.card.current")}
                        </span>
                      ) : null}
                      {plan.highlighted && !isCurrent ? (
                        <span className="pill border-[var(--accent-border)] bg-[var(--accent-tint)] text-[10px] text-[var(--accent-soft-text)]">
                          {t("billing.card.recommended")}
                        </span>
                      ) : null}
                    </div>
                  </div>

                  {/* price — an API value, always with its currency */}
                  <div className="mt-3.5">
                    {plan.price_on_application ? (
                      <p className="text-[19px] font-semibold tracking-tight text-[var(--text)]">
                        {t("billing.card.pricedOnRequest")}
                      </p>
                    ) : (
                      <>
                        <p className="flex flex-wrap items-baseline gap-1.5">
                          <span className="text-[21px] font-semibold tabular-nums tracking-tight text-[var(--text)]">
                            {money(amount, "MAD")}
                          </span>
                          <span className="text-[11.5px] text-mute">{perLabel}</span>
                          <span className="text-[11px] text-mute">
                            {t("billing.plan.exclVat")}
                          </span>
                        </p>
                        <p className="mt-0.5 text-[11px] text-dim">
                          {t("billing.plan.withVatPer", {
                            amount: n(amountWithVat),
                            rate: vatRate,
                            per: perLabel,
                          })}
                        </p>
                        <p className="mt-0.5 text-[10.5px] text-mute">
                          ≈ {money(eur, "EUR")} {perLabel}
                        </p>
                        {interval === "year" && plan.annual_saving_pct > 0 && (
                          <p className="mt-1 inline-flex items-center gap-1 rounded-md border border-ok-soft bg-ok-soft px-1.5 py-0.5 text-[10.5px] text-ok">
                            <IconCheck size={10} />
                            {t("billing.plan.saves", { amount: n(plan.annual_saving_mad) })}
                          </p>
                        )}
                      </>
                    )}
                  </div>

                  {/* inclusions: the plan's own limits */}
                  <dl className="mt-3.5 space-y-1.5 border-t border-line pt-3">
                    <div className="flex items-baseline justify-between gap-3">
                      <dt className="text-[11.5px] text-mute">{t("billing.plan.frameworks")}</dt>
                      <dd className="text-[12px] tabular-nums text-[var(--text)]">
                        {plan.frameworks_included > 0
                          ? n(plan.frameworks_included)
                          : t("billing.plan.unlimited")}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-3">
                      <dt className="text-[11.5px] text-mute">{t("billing.plan.clients")}</dt>
                      <dd className="text-[12px] tabular-nums text-[var(--text)]">
                        {plan.clients_included > 0
                          ? n(plan.clients_included)
                          : t("billing.plan.unlimited")}
                      </dd>
                    </div>
                    <div className="flex items-baseline justify-between gap-3">
                      <dt className="text-[11.5px] text-mute">{t("billing.plan.seats")}</dt>
                      <dd className="text-[12px] tabular-nums text-[var(--text)]">
                        {plan.seats > 0 ? n(plan.seats) : t("billing.plan.unlimited")}
                      </dd>
                    </div>
                  </dl>

                  {plan.features.length > 0 && (
                    <div className="mt-3">
                      <p className="text-[10px] uppercase tracking-[.11em] text-mute">
                        {t("billing.card.includedTitle")}
                      </p>
                      <ul className="mt-1.5 space-y-1">
                        {plan.features.map((f) => (
                          <li
                            key={f}
                            className="flex items-start gap-1.5 text-[11.5px] leading-relaxed text-dim"
                          >
                            <IconCheck size={11} className="mt-1 shrink-0 text-ok" />
                            <span>{f}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {plan.framework_note && (
                    <p className="mt-2 text-[10.5px] leading-relaxed text-mute">
                      {plan.framework_note}
                    </p>
                  )}

                  <div className="mt-auto pt-3.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={(event) => {
                          triggerRef.current = event.currentTarget;
                          openDialog(plan);
                        }}
                        disabled={isCurrent}
                        className={plan.highlighted || isCurrent ? "btn btn-primary" : "btn btn-ghost"}
                        aria-label={t("billing.request.open", { plan: plan.name })}
                      >
                        <IconReceipt size={14} />
                        {isCurrent ? t("billing.card.current") : t("billing.card.request")}
                      </button>
                      <button
                        type="button"
                        onClick={() => void choose(plan)}
                        disabled={checkingOut === plan.id || isCurrent}
                        className="btn btn-ghost"
                      >
                        {checkingOut === plan.id
                          ? t("billing.plan.preparing")
                          : t("billing.card.payByCard")}
                      </button>
                    </div>
                    <a
                      href={invoiceHref(plan)}
                      className="mt-2 inline-flex items-center gap-1 text-[10.5px] text-mute underline decoration-dotted underline-offset-2 hover:text-[var(--text)]"
                    >
                      {t("billing.checkout.emailInvoice")}
                      <IconArrowUpRight size={10} />
                    </a>
                    <p className="mt-1.5 text-[10px] text-mute">
                      {t("billing.tier.mapped", { tier: t(`billing.tier.${tier}`) })}
                    </p>
                  </div>
                </section>
              );
            })}
          </div>
        )}

        {/* ── checkout result: prepared or provider-not-wired ───────────── */}

        {checkout && (
          <section
            className={`card mt-4 ${checkout.configured ? "border-ok-soft" : "border-warn-soft"} animate-in`}
            aria-live="polite"
          >
            <h3 className="panel-title">
              {checkout.configured
                ? t("billing.checkout.prepared")
                : t("billing.checkout.notConnected")}
            </h3>
            <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim">
              {t("billing.checkout.summary", {
                plan: checkout.plan_id,
                interval:
                  checkout.interval === "year"
                    ? t("billing.checkout.annual")
                    : t("billing.checkout.monthly"),
                amount: n(checkout.amount_mad),
                eur: n(checkout.amount_eur),
                withVat: n(checkout.amount_mad_with_vat),
              })}
            </p>
            {checkout.message && (
              <p className="mt-1.5 text-[11.5px] leading-relaxed text-mute">{checkout.message}</p>
            )}
            {!checkout.configured && (
              <p className="mt-2 text-[11px] leading-relaxed text-mute">
                {t("billing.checkout.wireHint")}
              </p>
            )}
            {/* A redirect only exists when the server returned a real URL. */}
            {checkout.checkout_url && (
              <a href={checkout.checkout_url} className="btn btn-primary mt-3">
                {t("billing.plan.choose", { name: checkout.plan_id })}
              </a>
            )}
            {!checkout.configured && currentTier && (
              <button
                type="button"
                onClick={(event) => {
                  triggerRef.current = event.currentTarget;
                  openDialog(currentTier);
                }}
                className="btn btn-ghost mt-3"
              >
                <IconReceipt size={13} />
                {t("billing.card.request")}
              </button>
            )}
          </section>
        )}
        {checkoutError && (
          <div className="card mt-4 border-bad-soft animate-in" role="alert">
            <p className="text-[12.5px] leading-relaxed text-bad">{checkoutError}</p>
            <button
              type="button"
              onClick={() => setCheckoutError("")}
              className="btn btn-ghost mt-2.5"
            >
              {t("billing.checkout.retry")}
            </button>
          </div>
        )}

        {/* ── feature comparison matrix ─────────────────────────────────── */}
        {matrixRows.length > 0 && (
          <section className="card mt-5" aria-labelledby="billing-matrix-title">
            <h2 id="billing-matrix-title" className="panel-title">
              {t("billing.matrix.title")}
            </h2>
            <p className="mt-1.5 max-w-3xl text-[11.5px] leading-relaxed text-mute">
              {t("billing.matrix.lead")}
            </p>
            <div className="mt-3 -mx-1 overflow-x-auto scrollbar-thin">
              <table className="table min-w-[560px]">
                <thead>
                  <tr>
                    <th scope="col" className="pe-3">
                      {t("billing.matrix.capability")}
                    </th>
                    {sortedPlans.map((plan) => (
                      <th key={plan.id} scope="col" className="px-3 text-center">
                        <span className="block text-[var(--text)]">{plan.name}</span>
                        <span className="mt-0.5 block text-[10px] font-normal normal-case tracking-normal tabular-nums text-mute">
                          {plan.price_on_application
                            ? t("billing.card.pricedOnRequest")
                            : money(amountFor(plan), "MAD")}
                        </span>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {/* limits straight from the plan's numeric fields */}
                  {(
                    [
                      {
                        labelKey: "billing.matrix.row.frameworks",
                        value: (p: BillingPlan) => p.frameworks_included,
                      },
                      {
                        labelKey: "billing.matrix.row.clients",
                        value: (p: BillingPlan) => p.clients_included,
                      },
                      { labelKey: "billing.matrix.row.seats", value: (p: BillingPlan) => p.seats },
                    ]
                  ).map((row) => (
                    <tr key={row.labelKey}>
                      <th scope="row" className="pe-3 text-start font-normal text-dim">
                        {t(row.labelKey)}
                      </th>
                      {sortedPlans.map((plan) => {
                        const value = row.value(plan);
                        return (
                          <td key={plan.id} className="px-3 text-center tabular-nums text-[var(--text)]">
                            {value > 0 ? n(value) : t("billing.matrix.unlimited")}
                          </td>
                        );
                      })}
                    </tr>
                  ))}

                  {matrixRows.map((row) => (
                    <tr key={row.labelKey}>
                      <th scope="row" className="pe-3 text-start font-normal text-dim">
                        {t(row.labelKey)}
                      </th>
                      {sortedPlans.map((plan) => {
                        const state = cellState(plan, row.patterns);
                        const rowLabel = t(row.labelKey);
                        return (
                          <td key={plan.id} className="px-3 text-center">
                            {state === "named" ? (
                              <span className="inline-flex items-center justify-center text-ok">
                                <IconCheckCircle size={14} />
                                <span className="sr-only">
                                  {t("billing.matrix.included", {
                                    tier: plan.name,
                                    row: rowLabel,
                                  })}
                                </span>
                              </span>
                            ) : state === "inherited" ? (
                              <span className="inline-flex items-center justify-center text-dim">
                                <IconCheck size={13} />
                                <span className="sr-only">
                                  {t("billing.matrix.inherited", {
                                    tier: plan.name,
                                    row: rowLabel,
                                  })}
                                </span>
                              </span>
                            ) : (
                              <span className="text-mute">
                                <span aria-hidden="true">—</span>
                                <span className="sr-only">
                                  {t("billing.matrix.notIncluded", {
                                    tier: plan.name,
                                    row: rowLabel,
                                  })}
                                </span>
                              </span>
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <ul className="mt-2.5 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-line pt-2.5 text-[10.5px] text-mute">
              <li className="inline-flex items-center gap-1.5">
                <IconCheckCircle size={12} className="text-ok" />
                {t("billing.matrix.legendNamed")}
              </li>
              <li className="inline-flex items-center gap-1.5">
                <IconCheck size={12} className="text-dim" />
                {t("billing.matrix.legendInherited")}
              </li>
              <li className="inline-flex items-center gap-1.5">
                <span aria-hidden="true">—</span>
                {t("billing.matrix.legendAbsent")}
              </li>
            </ul>
          </section>
        )}

        {/* ── billing request history ───────────────────────────────────── */}
        <section className="card mt-5" aria-labelledby="billing-history-title">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div className="min-w-0">
              <h2 id="billing-history-title" className="panel-title">
                {t("billing.history.title")}
              </h2>
              <p className="mt-1.5 max-w-2xl text-[11.5px] leading-relaxed text-mute">
                {t("billing.history.lead")}
              </p>
            </div>
            {tenantAdmin && !requestsLoading && requests.length > 0 && (
              <span className="text-[11px] tabular-nums text-mute">
                {requests.length === 1
                  ? t("billing.history.countOne")
                  : t("billing.history.count", { count: n(requests.length) })}
              </span>
            )}
          </div>

          {!tenantAdmin ? (
            <div className="mt-3">
              <Empty
                compact
                icon={<IconShield size={18} />}
                title={t("billing.history.notAdmin.title")}
                body={t("billing.history.notAdmin.body")}
              />
            </div>
          ) : requestsLoading ? (
            <div className="mt-3 space-y-2" aria-live="polite">
              <span className="sr-only">{t("billing.history.loading")}</span>
              {Array.from({ length: 3 }).map((_, i) => (
                <div key={i} className="shimmer h-9 rounded" />
              ))}
            </div>
          ) : requestsError ? (
            <div className="mt-3 rounded-[10px] border border-bad-soft bg-bad-soft px-3 py-2.5" role="alert">
              <p className="text-[12px] leading-relaxed text-bad">
                {t("billing.history.error", { error: requestsError })}
              </p>
              <button
                type="button"
                onClick={() => void loadRequests()}
                className="btn btn-ghost mt-2"
              >
                {t("billing.history.retry")}
              </button>
            </div>
          ) : requests.length === 0 ? (
            <div className="mt-2">
              <Empty
                compact
                icon={<IconReceipt size={18} />}
                title={t("billing.history.empty.title")}
                body={t("billing.history.empty.body")}
                action={
                  <a href="#billing-plans" className="btn btn-ghost">
                    {t("billing.history.empty.action")}
                  </a>
                }
              />
            </div>
          ) : (
            <div className="mt-3 -mx-1 overflow-x-auto scrollbar-thin">
              <table className="table min-w-[760px]">
                <thead>
                  <tr>
                    <th scope="col" className="pe-3">
                      {t("billing.history.col.created")}
                    </th>
                    <th scope="col" className="px-3">
                      {t("billing.history.col.tier")}
                    </th>
                    <th scope="col" className="px-3">
                      {t("billing.history.col.deployment")}
                    </th>
                    <th scope="col" className="px-3">
                      {t("billing.history.col.cycle")}
                    </th>
                    <th scope="col" className="px-3">
                      {t("billing.history.col.status")}
                    </th>
                    <th scope="col" className="px-3">
                      {t("billing.history.col.requester")}
                    </th>
                    <th scope="col" className="ps-3">
                      {t("billing.history.col.notes")}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {requests.map((row) => (
                    <tr key={row.id}>
                      <td className="pe-3 whitespace-nowrap tabular-nums text-dim">
                        {d(row.created_at)}
                      </td>
                      <td className="px-3 text-[var(--text)]">
                        {t(`billing.tier.${row.plan_tier}`)}
                      </td>
                      <td className="px-3 text-dim">
                        {row.deployment_model === "self_hosted"
                          ? t("billing.deployment.selfHosted")
                          : t("billing.deployment.hosted")}
                      </td>
                      <td className="px-3 text-dim">
                        {row.billing_cycle === "annual"
                          ? t("billing.request.cycle.annual")
                          : t("billing.request.cycle.monthly")}
                      </td>
                      <td className="px-3">
                        <span className={`pill text-[10.5px] ${STATUS_TONE[row.status] || ""}`}>
                          {t(STATUS_LABEL_KEY[row.status])}
                        </span>
                      </td>
                      <td className="px-3">
                        <span className="block text-[12px] text-[var(--text)]">
                          {row.company_name}
                        </span>
                        <span className="block text-[10.5px] text-mute">{row.contact_email}</span>
                      </td>
                      <td className="ps-3 text-[11.5px] leading-relaxed text-mute">
                        {row.notes ? row.notes : t("billing.history.noNotes")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* ── how billing works ─────────────────────────────────────────── */}
        <section className="card mt-5" aria-labelledby="billing-how-title">
          <h2 id="billing-how-title" className="panel-title mb-2.5">
            {t("billing.how.title")}
          </h2>
          <div className="grid gap-4 sm:grid-cols-3">
            <div>
              <h3 className="text-[12px] font-medium text-[var(--text)]">
                {t("billing.how.metered")}
              </h3>
              <p className="mt-1 text-[11.5px] leading-relaxed text-mute">
                {t("billing.how.meteredBody")}
              </p>
            </div>
            <div>
              <h3 className="text-[12px] font-medium text-[var(--text)]">
                {t("billing.how.lapse")}
              </h3>
              <p className="mt-1 text-[11.5px] leading-relaxed text-mute">
                {t("billing.how.lapseBody")}
              </p>
            </div>
            <div>
              <h3 className="text-[12px] font-medium text-[var(--text)]">
                {t("billing.how.currency")}
              </h3>
              <p className="mt-1 text-[11.5px] leading-relaxed text-mute">
                {t("billing.how.currencyBody", {
                  rate: plans?.mad_per_eur ?? 0,
                  vat: vatRate,
                })}
              </p>
            </div>
          </div>
          <p className="mt-3.5 border-t border-line pt-2.5 text-[11.5px] leading-relaxed text-mute">
            {t("billing.how.engagements")}{" "}
            <Link
              href="/engagements"
              className="text-[var(--accent-soft-text)] underline decoration-dotted underline-offset-2"
            >
              {t("billing.how.assessmentsLink")}
            </Link>
          </p>
        </section>

        <p className="mt-4 text-[11px] leading-relaxed text-mute">
          {plans?.currency_note || t("billing.footnote")}
          {plans?.annual_note ? ` ${plans.annual_note}` : ""}
        </p>
      </div>

      {/* ── request dialog ─────────────────────────────────────────────── */}
      {dialogPlan && (
        <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-3 sm:items-center">
          <button
            type="button"
            className="fixed inset-0 bg-scrim backdrop-blur-[2px]"
            onClick={() => {
              if (!submitting) closeDialog();
            }}
            aria-label={t("billing.request.close")}
            tabIndex={-1}
          />
          <div
            ref={dialogRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="billing-request-title"
            aria-describedby="billing-request-lead"
            tabIndex={-1}
            className="animate-in relative my-auto w-full max-w-[560px] rounded-[var(--radius)] border border-line bg-[var(--surface)] p-5 shadow-[var(--shadow-3)] outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-lit)]"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="eyebrow">{t("billing.eyebrow")}</p>
                <h2
                  id="billing-request-title"
                  className="mt-1 text-[17px] font-semibold tracking-tight text-[var(--text)]"
                >
                  {t("billing.request.title")}
                </h2>
                <p
                  id="billing-request-lead"
                  className="mt-1 text-[11.5px] leading-relaxed text-mute"
                >
                  {t("billing.request.lead")}
                </p>
              </div>
              <button
                type="button"
                onClick={closeDialog}
                className="btn btn-ghost shrink-0 px-2 py-1 focus-visible:ring-2 focus-visible:ring-[var(--accent-lit)]"
                aria-label={t("billing.request.close")}
              >
                <IconClose size={13} />
              </button>
            </div>

            <p className="mt-2.5 rounded-[9px] border border-line bg-tint-1 px-3 py-2 text-[11.5px] leading-relaxed text-dim">
              {dialogPlan.price_on_application
                ? t("billing.request.priceQuote", { plan: dialogPlan.name })
                : t("billing.request.priceNote", {
                    plan: dialogPlan.name,
                    amount: n(
                      draft.cycle === "annual"
                        ? dialogPlan.price_mad_annual
                        : dialogPlan.price_mad,
                    ),
                    per: draft.cycle === "annual" ? t("billing.plan.perYear") : t("billing.plan.perMonth"),
                  })}
            </p>

            <form
              onSubmit={submitRequest}
              className="mt-3.5"
              noValidate
              aria-label={t("billing.request.summary", {
                tier: t(`billing.tier.${draft.tier}`),
                model:
                  deployment === "self_hosted"
                    ? t("billing.deployment.selfHosted")
                    : t("billing.deployment.hosted"),
                cycle:
                  draft.cycle === "annual"
                    ? t("billing.request.cycle.annual")
                    : t("billing.request.cycle.monthly"),
              })}
            >
              {/* Errors are announced, not just coloured. */}
              {fieldErrors.form && (
                <p
                  role="alert"
                  className="mb-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2.5 text-[12px] leading-relaxed text-bad"
                >
                  {fieldErrors.form}
                </p>
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="billing-request-email">
                    {t("billing.request.field.email")}
                  </label>
                  <input
                    id="billing-request-email"
                    type="email"
                    inputMode="email"
                    autoComplete="email"
                    className="input"
                    value={draft.email}
                    onChange={(e) => setDraft({ ...draft, email: e.target.value })}
                    aria-invalid={fieldErrors.email ? true : undefined}
                    aria-describedby={fieldErrors.email ? "billing-request-email-error" : undefined}
                    required
                  />
                  {fieldErrors.email && (
                    <p
                      id="billing-request-email-error"
                      role="alert"
                      className="mt-1 text-[11px] text-bad"
                    >
                      {fieldErrors.email}
                    </p>
                  )}
                </div>

                <div className="sm:col-span-2">
                  <label className="label" htmlFor="billing-request-company">
                    {t("billing.request.field.company")}
                  </label>
                  <input
                    id="billing-request-company"
                    className="input"
                    autoComplete="organization"
                    value={draft.company}
                    onChange={(e) => setDraft({ ...draft, company: e.target.value })}
                    aria-invalid={fieldErrors.company ? true : undefined}
                    aria-describedby={
                      fieldErrors.company ? "billing-request-company-error" : undefined
                    }
                    required
                  />
                  {fieldErrors.company && (
                    <p
                      id="billing-request-company-error"
                      role="alert"
                      className="mt-1 text-[11px] text-bad"
                    >
                      {fieldErrors.company}
                    </p>
                  )}
                </div>

                <div>
                  <label className="label" htmlFor="billing-request-tier">
                    {t("billing.request.field.tier")}
                  </label>
                  <select
                    id="billing-request-tier"
                    className="input"
                    value={draft.tier}
                    onChange={(e) =>
                      setDraft({ ...draft, tier: e.target.value as InvoiceRequestPlanTier })
                    }
                  >
                    {TIER_ORDER.map((tier) => (
                      <option key={tier} value={tier}>
                        {t(`billing.tier.${tier}`)}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="label" htmlFor="billing-request-cycle">
                    {t("billing.request.field.cycle")}
                  </label>
                  <select
                    id="billing-request-cycle"
                    className="input"
                    value={draft.cycle}
                    onChange={(e) =>
                      setDraft({ ...draft, cycle: e.target.value as InvoiceRequestCycle })
                    }
                  >
                    <option value="monthly">{t("billing.request.cycle.monthly")}</option>
                    <option value="annual">{t("billing.request.cycle.annual")}</option>
                  </select>
                </div>

                <div className="sm:col-span-2">
                  <label className="label" htmlFor="billing-request-deployment">
                    {t("billing.request.field.deployment")}
                  </label>
                  <select
                    id="billing-request-deployment"
                    className="input"
                    value={deployment}
                    onChange={(e) => setDeployment(e.target.value as InvoiceRequestDeployment)}
                  >
                    <option value="hosted_saas">{t("billing.deployment.hosted")}</option>
                    <option value="self_hosted">{t("billing.deployment.selfHosted")}</option>
                  </select>
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                    {t("billing.deployment.appliesTo", {
                      model:
                        deployment === "self_hosted"
                          ? t("billing.deployment.selfHosted")
                          : t("billing.deployment.hosted"),
                    })}
                  </p>
                </div>

                <div className="sm:col-span-2">
                  <label className="label" htmlFor="billing-request-notes">
                    {t("billing.request.field.notes")}{" "}
                    <span className="normal-case tracking-normal text-mute">
                      ({t("common.optional")})
                    </span>
                  </label>
                  <textarea
                    id="billing-request-notes"
                    className="input min-h-[70px] resize-y text-[12px] leading-relaxed"
                    placeholder={t("billing.request.notesPlaceholder")}
                    value={draft.notes}
                    onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
                  />
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center justify-end gap-2 border-t border-line pt-3.5">
                <button
                  type="button"
                  onClick={closeDialog}
                  disabled={submitting}
                  className="btn btn-ghost"
                >
                  {t("billing.request.cancel")}
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  aria-busy={submitting}
                  className="btn btn-primary focus-visible:ring-2 focus-visible:ring-[var(--accent-lit)]"
                >
                  {submitting ? t("billing.request.submitting") : t("billing.request.submit")}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ── toasts ─────────────────────────────────────────────────────── */}
      {createPortal(
        <div
          className="pointer-events-none fixed bottom-4 end-4 z-[60] flex w-[min(92vw,380px)] flex-col gap-2"
          role="status"
          aria-live="polite"
          aria-label={t("billing.toast.region")}
        >
        {toasts.map((toast) => (
          <div
            key={toast.id}
            className={`pointer-events-auto flex items-start gap-2 rounded-[10px] border px-3 py-2.5 shadow-[var(--shadow-2)] ${
              toast.tone === "ok"
                ? "border-[var(--ok-border)] bg-[var(--ok-soft)]"
                : "border-[var(--bad-border)] bg-[var(--bad-soft)]"
            }`}
          >
            {toast.tone === "ok" ? (
              <IconCheckCircle size={14} className="mt-0.5 shrink-0 text-ok" />
            ) : (
              <IconAlert size={14} className="mt-0.5 shrink-0 text-bad" />
            )}
            <p
              className={`min-w-0 flex-1 text-[11.5px] leading-relaxed ${
                toast.tone === "ok" ? "text-ok" : "text-bad"
              }`}
            >
              {toast.message}
            </p>
            <button
              type="button"
              onClick={() => dismissToast(toast.id)}
              className="shrink-0 rounded p-0.5 text-mute transition hover:text-[var(--text)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]"
              aria-label={t("billing.toast.dismiss")}
            >
              <IconClose size={12} />
            </button>
          </div>
        ))}
        </div>,
        document.body,
      )}
    </AppShell>
  );
}
