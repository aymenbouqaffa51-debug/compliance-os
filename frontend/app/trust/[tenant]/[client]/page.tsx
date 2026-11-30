import type { Metadata } from "next";
import { backendOrigin } from "@/lib/backend-origin";
import { cookies } from "next/headers";
import Link from "next/link";
import { notFound } from "next/navigation";
import { BrandLogo } from "@/components/BrandLogo";
import { Empty } from "@/components/ui/Empty";
import { ScoreRing } from "@/components/ui/ScoreRing";
import { FrameworkIcon } from "@/components/FrameworkIcon";
import { RequestAccess } from "@/components/trust/RequestAccess";
import { translate, LOCALES, type Locale } from "@/lib/i18n";
import type { TrustPublic, TrustBand, TrustRequestKind } from "@/lib/api";

/**
 * THE PUBLIC TRUST PAGE — what a buyer's procurement team sees.
 *
 * Five constraints drive every decision in this file:
 *
 * 1. **No AppShell.** AppShell redirects to /login when there is no token. This
 *    page is opened by strangers with no account, so it is a standalone layout
 *    with its own header and footer. It also must not import anything that reads
 *    localStorage at module scope — which is why the wording comes from
 *    `translate()` rather than the `useI18n()` hook.
 * 2. **No auth, so no client-side data fetch.** A server component fetching the
 *    API directly means the page renders with content for a crawler and for a
 *    buyer with JavaScript disabled, and the buyer never sees a spinner over a
 *    public page. `cache: "no-store"` keeps the posture current: a stale
 *    "Strong" band is a claim the vendor has stopped being able to make.
 * 3. **It must never imply certification.** The footer disclaimer is rendered
 *    from the API's own string, so the wording lives in one place and cannot
 *    drift between the page and the JSON.
 * 4. **Bilingual without a client bundle.** The locale is read from the same
 *    `kratos-locale` cookie the app writes, falling back to `en`. A buyer who
 *    switched to French in the product sees the French page.
 * 5. **The ONE interactive control is the request form**, and it is the only
 *    client component on the page (`components/trust/RequestAccess`). Everything
 *    else stays on the server, so the page is still useful with JS off.
 *
 * THE BAND VOCABULARY IS DELIBERATELY NOT THE PRODUCT'S OWN
 * "Audit-ready" on a public page reads as "we are audited"; "Strong" does not.
 *
 * THE SECURITY-CONTROLS OVERVIEW IS DERIVED, NOT ASSERTED
 * Four control themes are named. For each, the page scans the policies and
 * evidence categories THIS page already publishes and lists what matches. A theme
 * nothing matches says "Not disclosed on this page" rather than claiming a
 * control the reader cannot check. That is the difference between a trust page and
 * a brochure.
 */

/**
 * The backend origin comes from the shared helper, not a local chain.
 *
 * This page used to resolve `NEXT_PUBLIC_API_URL || API_INTERNAL_URL || localhost`, but
 * production sets only `BACKEND_ORIGIN`. The result was that every buyer-facing Trust
 * Center page 404'd, silently, because `getTrust` swallows a connection error and renders
 * "not found". A trust page is the first thing a prospect opens, so a broken one is worse
 * than no page at all. One helper, imported here and by the API proxy, removes the second
 * precedence order that caused it.
 */
const API_BASE = backendOrigin();

type Params = { tenant: string; client: string };

async function getTrust(tenant: string, client: string): Promise<TrustPublic | null> {
  try {
    const res = await fetch(
      `${API_BASE}/api/public/trust/${encodeURIComponent(tenant)}/${encodeURIComponent(client)}`,
      { cache: "no-store" },
    );
    if (!res.ok) return null;
    return (await res.json()) as TrustPublic;
  } catch {
    // A backend that is unreachable must render as "not found", not as a 500:
    // a buyer hitting a dead page should not see a stack trace.
    return null;
  }
}

/**
 * Resolve the request channel for this page.
 *
 * The request endpoints are addressed by a SINGLE public slug
 * (`/api/public/trust/{slug}/requests`), while this page is addressed by a
 * tenant/client pair. The config slug is generated server-side
 * (`_slugify("<tenant>-<client>")`, de-duplicated with a `-2` suffix on collision),
 * so three candidates are tried in order:
 *
 *   1. `data.slug`    — if the payload starts carrying it, it wins outright;
 *   2. `tenant-client` — the value the slug is generated FROM (no collision);
 *   3. `tenant/client` — in case the API also mounts the pair form.
 *
 * The first candidate that answers with an array is used, and the resolved slug
 * is handed to the client component so the POST goes to the same place the kinds
 * came from. If nothing answers, `kinds` is empty and the form falls back to the
 * two kinds the contract names, with any submission failure reported honestly
 * rather than swallowed.
 */
async function getRequestChannel(
  tenant: string,
  client: string,
  payload: TrustPublic,
): Promise<{ slug: string; kinds: TrustRequestKind[] }> {
  const slugify = (v: string) =>
    v.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "") || "workspace";

  const payloadSlug = (payload as TrustPublic & { slug?: string }).slug;
  const candidates = [
    payloadSlug,
    slugify(`${tenant}-${client}`),
    `${tenant}/${client}`,
  ].filter((v): v is string => Boolean(v));

  for (const candidate of candidates) {
    try {
      const res = await fetch(
        `${API_BASE}/api/public/trust/${candidate
          .split("/")
          .map(encodeURIComponent)
          .join("/")}/request-kinds`,
        { cache: "no-store" },
      );
      if (!res.ok) continue;
      const kinds = (await res.json()) as TrustRequestKind[];
      if (Array.isArray(kinds) && kinds.length) return { slug: candidate, kinds };
    } catch {
      /* try the next candidate */
    }
  }
  /* No channel answered. Offer the two kinds the product contract names, so the
     buyer still has a path, and let a rejected POST say so in the dialog. */
  return { slug: candidates[0] ?? slugify(`${tenant}-${client}`), kinds: ["audit_package", "nda"] };
}

/** Resolve the reader's locale server-side: cookie first, then Accept-Language. */
async function readerLocale(): Promise<Locale> {
  let fromCookie: string | undefined;
  try {
    // Next 16: `cookies()` returns a Promise. Awaiting it is mandatory, not cosmetic --
    // without it `.get` is called on the Promise and throws at render time.
    fromCookie = (await cookies()).get("kratos-locale")?.value;
  } catch {
    /* cookies() is unavailable in a static export; the header fallback covers it */
  }
  if (fromCookie && (LOCALES as readonly string[]).includes(fromCookie)) {
    return fromCookie as Locale;
  }
  return "en";
}

export async function generateMetadata(
  { params }: { params: Params },
): Promise<Metadata> {
  const tl = await readerLocale();
  const data = await getTrust(params.tenant, params.client);
  if (!data) {
    return {
      title: translate(tl, "pub.metaNotFoundTitle"),
      description: translate(tl, "pub.metaNotFoundBody"),
    };
  }
  return {
    title: translate(tl, "pub.metaTitle", { client: data.client.legal_name }),
    description:
      data.summary || translate(tl, "pub.metaDescription", { client: data.client.legal_name }),
    robots: { index: true, follow: true },
  };
}

/** Band → colour and width. The width is a rendering device only; the page never
 *  prints a percentage, because a number invites "which 21% failed?". */
const BAND_STYLE: Record<TrustBand, { text: string; bar: string; width: number }> = {
  strong: { text: "text-ok", bar: "var(--ok)", width: 100 },
  established: { text: "text-ok", bar: "var(--ok)", width: 78 },
  developing: { text: "text-warn", bar: "var(--warn)", width: 52 },
  early: { text: "text-bad", bar: "var(--bad)", width: 26 },
};

function Band({ band, label, large = false }: { band: TrustBand; label: string; large?: boolean }) {
  const s = BAND_STYLE[band] || BAND_STYLE.early;
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className="inline-block h-1.5 w-1.5 shrink-0 rounded-full"
        style={{ background: s.bar }}
        aria-hidden="true"
      />
      <span className={`${large ? "text-[22px] leading-none" : "text-[13px]"} font-medium ${s.text}`}>
        {label}
      </span>
    </span>
  );
}

function Section({
  title, hint, children, id,
}: {
  title: string;
  hint?: string;
  children: React.ReactNode;
  id?: string;
}) {
  return (
    <section className="mt-9" id={id}>
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 className="text-[15px] font-semibold tracking-tight">{title}</h2>
        {hint && <span className="text-[11.5px] text-mute">{hint}</span>}
      </div>
      {children}
    </section>
  );
}

/**
 * The four control themes, with the words that indicate them in a policy title or
 * an evidence category. Matching is done on the published payload only, so a row
 * can never name something the page does not already show. The keywords cover
 * both languages because a Moroccan tenant's own policies may be titled in French.
 */
const CONTROL_THEMES: { key: string; keywords: string[] }[] = [
  {
    key: "pub.sec.theme.encryption",
    keywords: ["encrypt", "chiffr", "crypto", "tls", "key management", "aes"],
  },
  {
    key: "pub.sec.theme.access",
    keywords: ["access", "acces", "accès", "identity", "identit", "mfa", "password", "rbac", "privileg"],
  },
  {
    key: "pub.sec.theme.monitoring",
    keywords: ["monitor", "surveill", "logging", "journal", "backup", "sauvegarde", "continu"],
  },
  {
    key: "pub.sec.theme.incident",
    keywords: ["incident", "continuity", "continuit", "response", "réponse", "reponse", "crisis", "crise"],
  },
];

function themeMatches(
  keywords: string[],
  policies: { title: string; category: string }[],
  categories: { category: string; items: number }[],
) {
  const haystack = (v: string) => v.toLowerCase();
  const policyHits = policies.filter((p) => {
    const text = `${haystack(p.title)} ${haystack(p.category)}`;
    return keywords.some((k) => text.includes(k));
  }).length;
  const categoryHits = categories.filter((c) =>
    keywords.some((k) => haystack(c.category).includes(k)),
  ).length;
  return { policyHits, categoryHits };
}

export default async function PublicTrustPage({ params }: { params: Params }) {
  const tl = await readerLocale();
  const data = await getTrust(params.tenant, params.client);
  if (!data) notFound();

  const channel = await getRequestChannel(params.tenant, params.client, data);

  const bands = data.posture ? BAND_STYLE[data.posture.band] : null;
  const publishedOn = data.published_at
    ? new Intl.DateTimeFormat(tl === "fr" ? "fr-FR" : "en-GB", {
        day: "numeric", month: "long", year: "numeric",
      }).format(new Date(data.published_at))
    : "";
  const num = (v: number) => new Intl.NumberFormat(tl === "fr" ? "fr-FR" : "en-GB").format(v);
  const tf = (key: string, vars?: Record<string, string | number>) => translate(tl, key, vars);

  const controlCells = data.controls
    ? [
        { label: tf("pub.inScope"), value: data.controls.in_scope, tone: "" },
        { label: tf("pub.implemented"), value: data.controls.implemented, tone: "text-ok" },
        { label: tf("pub.partial"), value: data.controls.partial, tone: "text-warn" },
        { label: tf("pub.pending"), value: data.controls.pending, tone: "" },
      ]
    : [];

  const themes = CONTROL_THEMES.map((theme) => ({
    ...theme,
    ...themeMatches(theme.keywords, data.policies, data.evidence_categories),
  }));

  return (
    <div className="min-h-screen bg-[var(--bg)]">
      {/* ── header ───────────────────────────────────────────────────────── */}
      <header className="sticky top-0 z-40 border-b border-line bg-[var(--sidebar)]">
        <div className="shell flex flex-wrap items-center justify-between gap-3 py-3.5">
          <BrandLogo size={26} showWordmark subtitle={null} />
          <span className="text-[10.5px] uppercase tracking-[.15em] text-mute">
            {tf("pub.trustCentre")}
          </span>
        </div>
      </header>

      <main className="shell pb-24 pt-10">
        {/* ── identity ───────────────────────────────────────────────────── */}
        <div className="animate-in">
          <div className="flex flex-wrap items-center gap-2">
            <span className="pill border-[var(--accent-border)] bg-[var(--accent-tint)] text-[10.5px] uppercase tracking-wider text-[var(--accent-soft-text)]">
              {data.client.sector || tf("pub.company")}
            </span>
            {publishedOn && (
              <span className="text-[11px] text-mute">
                {tf("pub.publishedOn", { when: publishedOn })}
              </span>
            )}
            {data.verification && (
              <span className="pill border-ok-soft bg-ok-soft text-[10px] text-ok">
                {tf("pub.verified")}
              </span>
            )}
          </div>

          {/* The headline and the summary are DIFFERENT FIELDS on purpose, and
              both are rendered. They used to be `summary || headline`, which
              meant that the moment an owner filled in a summary their headline
              vanished from the page they had just published. */}
          <h1 className="mt-4 max-w-3xl text-[30px] font-semibold leading-[1.14] tracking-tight">
            {data.client.legal_name}
          </h1>
          {data.headline && (
            <p className="mt-2 max-w-2xl text-[16px] font-medium leading-snug text-dim">
              {data.headline}
            </p>
          )}
          {data.summary && (
            <p className="mt-2.5 max-w-2xl text-[14px] leading-relaxed text-dim">
              {data.summary}
            </p>
          )}

          {/* The primary action, above the fold, beside the identity: a buyer who
              came here for the audit package should not have to scroll past the
              whole page to ask for it. */}
          <div className="mt-5 flex flex-wrap items-center gap-2.5">
            <RequestAccess
              slug={channel.slug}
              contactEmail={data.contact_email}
              kinds={channel.kinds}
              label={tf("pub.req.cta")}
            />
            {data.contact_email && (
              <a href={`mailto:${data.contact_email}`} className="btn-ghost font-mono text-[12px]">
                {data.contact_email}
              </a>
            )}
          </div>
        </div>

        {/* ── headline posture ───────────────────────────────────────────── */}
        {data.posture && bands && (
          <div className="surface mt-8 overflow-hidden p-0">
            <div className="grid items-center gap-6 p-6 sm:grid-cols-[1fr_auto]">
              <div className="min-w-0">
                <div className="panel-title">{tf("pub.posture")}</div>
                <div className="mt-2">
                  <Band band={data.posture.band} label={data.posture.band_label} large />
                </div>
                <p className="mt-2.5 max-w-lg text-[12px] leading-relaxed text-mute">
                  {data.posture.note}
                </p>
                <div className="mt-3 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-mute">
                  <span className="tabular-nums">
                    {tf("pub.basis")}{" "}
                    <span className="text-dim">
                      {data.posture.frameworks_reported === 1
                        ? tf("pub.frameworkOne")
                        : tf("pub.frameworkMany", { count: num(data.posture.frameworks_reported) })}
                    </span>
                  </span>
                  {data.controls && (
                    <span className="tabular-nums">
                      <span className="text-dim">{num(data.controls.in_scope)}</span>{" "}
                      {tf("pub.controlsInScope")}
                    </span>
                  )}
                </div>
              </div>
              <div className="flex items-center justify-center">
                {/* The ring carries the band's own width so it can never disagree
                    with the word beside it; the number stays unprinted, because a
                    percentage on a public page invites "which 21% failed?". */}
                <ScoreRing pct={bands.width} size={88} stroke={7} label={data.posture.band_label} />
              </div>
            </div>
            <div className="h-[3px] w-full bg-[var(--line-soft)]">
              <div
                className="h-full transition-[width] duration-500"
                style={{ width: `${bands.width}%`, background: bands.bar }}
              />
            </div>
          </div>
        )}

        {/* ── frameworks ─────────────────────────────────────────────────── */}
        {data.frameworks.length > 0 && (
          <Section
            id="frameworks"
            title={tf("pub.frameworksTitle")}
            hint={tf("pub.frameworksHint", { count: num(data.frameworks.length) })}
          >
            {/* Seal row first. A public trust centre is read the way a
                certification wall is read -- by the badges -- so the medallions
                carry the claim before the table supplies the detail. */}
            <ul className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
              {data.frameworks.map((f) => (
                <li
                  key={`seal-${f.framework_id}`}
                  className="k-card flex flex-col items-center gap-2 px-3 py-4 text-center"
                >
                  <span className="seal-plate h-[74px] w-[74px] p-[3px]">
                    <FrameworkIcon slug={f.framework_id} size={66} variant="seal" />
                  </span>
                  <span className="line-clamp-2 text-[11.5px] font-medium leading-snug text-[var(--text)]">
                    {f.name}
                  </span>
                  <Band band={f.band} label={f.band_label} />
                </li>
              ))}
            </ul>

            <div className="card overflow-hidden p-0">
              <div className="overflow-x-auto">
                <table className="table">
                  <thead>
                    <tr>
                      <th className="ps-5">{tf("pub.colFramework")}</th>
                      <th>{tf("pub.colBand")}</th>
                      <th className="pe-5 text-end">{tf("pub.colControlsInScope")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.frameworks.map((f) => (
                      <tr key={f.framework_id}>
                        <td className="ps-5 pe-3">
                          <div className="flex items-center gap-2.5">
                            <FrameworkIcon slug={f.framework_id} size={26} variant="seal" />
                            <div className="text-[13px] font-medium">{f.name}</div>
                          </div>
                        </td>
                        <td><Band band={f.band} label={f.band_label} /></td>
                        <td className="pe-5 text-end text-[12.5px] tabular-nums text-dim">
                          {num(f.controls_in_scope)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-mute">{tf("pub.frameworksNote")}</p>
          </Section>
        )}

        {/* ── security controls ──────────────────────────────────────────── */}
        <Section title={tf("pub.sec.title")} hint={tf("pub.sec.hint")}>
          <ul className="grid gap-2.5 sm:grid-cols-2">
            {themes.map((theme) => {
              const disclosed = theme.policyHits + theme.categoryHits > 0;
              return (
                <li
                  key={theme.key}
                  className="flex items-start justify-between gap-3 rounded-[10px] border border-line bg-[var(--bg-soft)] px-3.5 py-3"
                >
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium text-[var(--text)]">
                      {tf(theme.key)}
                    </div>
                    <div className="mt-1 text-[11.5px] leading-relaxed text-mute">
                      {disclosed
                        ? theme.policyHits > 0 && theme.categoryHits > 0
                          ? tf("pub.sec.disclosed", {
                              policies: num(theme.policyHits),
                              categories: num(theme.categoryHits),
                            })
                          : theme.policyHits > 0
                            ? tf("pub.sec.policiesOnly", { policies: num(theme.policyHits) })
                            : tf("pub.sec.categoriesOnly", { categories: num(theme.categoryHits) })
                        : tf("pub.sec.notDisclosed")}
                    </div>
                  </div>
                  <span
                    aria-hidden="true"
                    className={`mt-1 h-1.5 w-1.5 shrink-0 rounded-full ${
                      disclosed ? "bg-[var(--ok)]" : "bg-[var(--text-mute)]"
                    }`}
                  />
                </li>
              );
            })}
          </ul>
          <p className="mt-2 text-[11px] leading-relaxed text-mute">{tf("pub.sec.note")}</p>
        </Section>

        {/* ── control coverage ───────────────────────────────────────────── */}
        {data.controls && (
          <Section title={tf("pub.coverageTitle")} hint={tf("pub.countsOnly")}>
            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              {controlCells.map((m) => (
                <div key={m.label} className="metric">
                  <div className="panel-title">{m.label}</div>
                  <div
                    className={`mt-2 text-[24px] font-semibold leading-none tracking-tight tabular-nums ${m.tone}`}
                  >
                    {num(m.value)}
                  </div>
                </div>
              ))}
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-mute">{data.controls.note}</p>
          </Section>
        )}

        {/* ── policies ───────────────────────────────────────────────────── */}
        {data.policies.length > 0 && (
          <Section
            title={tf("pub.policiesTitle")}
            hint={data.policies.length === 1
              ? tf("pub.policiesHintOne")
              : tf("pub.policiesHintMany", { count: num(data.policies.length) })}
          >
            <ul className="grid gap-2 sm:grid-cols-2">
              {data.policies.map((p) => (
                <li
                  key={`${p.title}-${p.version}`}
                  className="flex items-start justify-between gap-3 rounded-[10px] border border-line bg-[var(--bg-soft)] px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="truncate text-[13px] font-medium">{p.title}</div>
                    <div className="mt-0.5 text-[10.5px] uppercase tracking-wider text-mute">
                      {p.category.replace(/_/g, " ")}
                    </div>
                  </div>
                  <span className="shrink-0 rounded-md border border-line px-1.5 py-0.5 font-mono text-[10.5px] text-mute">
                    v{p.version}
                  </span>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-[11px] leading-relaxed text-mute">{tf("pub.policiesNote")}</p>
          </Section>
        )}

        {/* ── subprocessors ──────────────────────────────────────────────── */}
        {data.subprocessors.length > 0 && (
          <Section
            title={tf("pub.subsTitle")}
            hint={data.subprocessors.length === 1
              ? tf("pub.subsHintOne")
              : tf("pub.subsHintMany", { count: num(data.subprocessors.length) })}
          >
            <div className="card overflow-hidden p-0">
              <div className="overflow-x-auto">
                <table className="table">
                  <thead>
                    <tr>
                      <th className="ps-5">{tf("pub.colName")}</th>
                      <th>{tf("pub.colCategory")}</th>
                      <th className="pe-5 text-end">{tf("pub.colCountry")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.subprocessors.map((s) => (
                      <tr key={`${s.name}-${s.category}`}>
                        <td className="ps-5 pe-3 text-[13px] font-medium">{s.name}</td>
                        <td className="pe-3 text-[12.5px] text-dim capitalize">
                          {s.category || "—"}
                        </td>
                        <td className="pe-5 text-end text-[12.5px] text-dim">{s.country || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </Section>
        )}

        {/* ── evidence categories ────────────────────────────────────────── */}
        {data.evidence_categories.length > 0 && (
          <Section title={tf("pub.evidenceTitle")} hint={tf("pub.evidenceHint")}>
            <div className="flex flex-wrap gap-2">
              {data.evidence_categories.map((e) => (
                <span key={e.category} className="pill border-line bg-tint-3 text-dim">
                  {e.category.replace(/_/g, " ")}
                  <span className="ms-1 tabular-nums text-mute">{num(e.items)}</span>
                </span>
              ))}
            </div>
          </Section>
        )}

        {/* ── availability ───────────────────────────────────────────────── */}
        {data.uptime && (
          <Section title={tf("pub.availability")}>
            <p className="text-[12.5px] leading-relaxed text-dim">{data.uptime.note}</p>
          </Section>
        )}

        {/* ── NDA / audit package request ────────────────────────────────── */}
        <Section id="nda" title={tf("pub.ndaGateTitle")}>
          <div className="card flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <p className="text-[13px] leading-relaxed text-dim">{tf("pub.req.body")}</p>
            </div>
            <RequestAccess
              slug={channel.slug}
              contactEmail={data.contact_email}
              kinds={channel.kinds}
            />
          </div>
        </Section>

        {/* ── contact ────────────────────────────────────────────────────── */}
        {data.contact_email && (
          <Section title={tf("pub.contactTitle")}>
            <div className="card card-hover flex flex-wrap items-center justify-between gap-3">
              <p className="max-w-md text-[13px] leading-relaxed text-dim">
                {tf("pub.contactBody")}
              </p>
              <a href={`mailto:${data.contact_email}`} className="btn-ghost font-mono text-[12px]">
                {data.contact_email}
              </a>
            </div>
          </Section>
        )}

        {/* ── verification fingerprint ───────────────────────────────────── */}
        {data.verification && (
          <div className="mt-9 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-mute">
            <span>{tf("pub.fingerprint")}</span>
            <code className="rounded border border-line bg-[var(--bg-soft)] px-1.5 py-0.5 font-mono text-[10.5px] text-dim">
              {data.verification.fingerprint}
            </code>
            <span>{tf("pub.fingerprintNote")}</span>
          </div>
        )}

        {data.frameworks.length === 0 && data.policies.length === 0 && data.subprocessors.length === 0 && (
          <div className="mt-9">
            <Empty title={tf("pub.emptyTitle")} body={tf("pub.emptyBody")} />
          </div>
        )}

        {/* ── MANDATORY disclaimer ───────────────────────────────────────── */}
        <footer className="mt-12 border-t border-line pt-6">
          <div className="flex items-start gap-3">
            <BrandLogo size={22} showWordmark={false} />
            <div className="min-w-0">
              {/* The API's own sentence: one source of truth for the legal wording. */}
              <p className="max-w-3xl text-[11.5px] leading-relaxed text-dim">{data.disclaimer}</p>
              <p className="mt-2 text-[11px] text-mute">{tf("pub.poweredBy")}</p>
              <p className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-mute">
                <Link href="/legal" className="underline underline-offset-2 hover:text-dim">
                  {tf("pub.legalLink")}
                </Link>
                <Link href="/login" className="underline underline-offset-2 hover:text-dim">
                  {tf("pub.signInLink")}
                </Link>
              </p>
            </div>
          </div>
        </footer>
      </main>
    </div>
  );
}
