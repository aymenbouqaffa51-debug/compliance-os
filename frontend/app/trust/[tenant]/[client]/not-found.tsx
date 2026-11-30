import { cookies } from "next/headers";
import { BrandLogo } from "@/components/BrandLogo";
import { translate, LOCALES, type Locale } from "@/lib/i18n";

/**
 * The 404 for a trust centre that is not published.
 *
 * Lives here rather than inline in page.tsx so the page can call notFound() and
 * return a real HTTP 404. A public page that answers 200 while announcing it has
 * nothing is worse than a 404: a search engine indexes it and a buyer cannot tell
 * a dead link from a live-but-empty company.
 *
 * Deliberately says nothing about WHY it is missing. "Not published yet" and
 * "this slug never existed" must look identical, so a stranger cannot probe for
 * which companies are customers but have not launched their page.
 *
 * BILINGUAL WITHOUT A CLIENT BUNDLE. This renders outside the LocaleProvider, so
 * it reads the same `kratos-locale` cookie the app writes and translates through
 * `translate()`. With no cookie it shows both languages — the one case where
 * guessing would be worse than showing both.
 */
async function readerLocale(): Promise<Locale | null> {
  let raw: string | undefined;
  try {
    // Next 16: `cookies()` is async.
    raw = (await cookies()).get("kratos-locale")?.value;
  } catch {
    /* no request scope (static render, unit test): fall through to bilingual */
  }
  if (raw && (LOCALES as readonly string[]).includes(raw)) return raw as Locale;
  return null;
}

export default async function TrustNotFound() {
  const locale = await readerLocale();
  const labels: Locale[] = locale ? [locale] : [...LOCALES];

  return (
    <main className="min-h-screen bg-[var(--bg)]">
      <div className="shell flex flex-col justify-center py-24">
        <BrandLogo size={30} showWordmark subtitle={null} />

        <div className="mt-10 max-w-xl">
          {labels.map((lc, i) => (
            <div key={lc} className={i > 0 ? "mt-7 border-t border-line pt-6" : ""}>
              <p className="eyebrow">{translate(lc, "pub.notFoundEyebrow")}</p>
              <h1 className="mt-2 text-[24px] font-semibold leading-tight tracking-tight">
                {translate(lc, "pub.notFoundTitle")}
              </h1>
              <p className="mt-2 text-[13.5px] leading-relaxed text-dim">
                {translate(lc, "pub.notFoundBody")}
              </p>
            </div>
          ))}

          <p className="mt-8 text-[11.5px] text-mute">
            {translate(locale ?? "en", "pub.notFoundPoweredBy")}
          </p>
        </div>
      </div>
    </main>
  );
}
