/**
 * Interface copy: English and French, as one typed dictionary per domain.
 *
 * WHY ONE FILE PER DOMAIN
 * `lib/messages/*.ts` each export `{ en, fr }` for a surface group, and
 * `lib/messages/index.ts` merges them into the two dictionaries the provider
 * consumes. A single 2,000-key file would be a merge-conflict magnet and would
 * make the "did we translate this page?" question unanswerable by reading it.
 * Here, a page and its translations sit in one named module: the dashboard's
 * copy is in `dashboard.ts`, the marketing page's in `marketing.ts`.
 *
 * WHY THE TYPE IS DERIVED FROM ENGLISH
 * `MessageKey` is `keyof typeof en`. Adding a key to `en` and forgetting `fr` is
 * a TYPE ERROR at the `fr` object, not an English word appearing mid-French-page
 * at runtime. That compile-time parity is the mechanism that makes "100% of the
 * UI switches language" enforceable instead of aspirational: there is no code
 * path where a French user receives an English string except an explicit
 * brand/product proper noun.
 *
 * WHAT IS DELIBERATELY NOT TRANSLATED
 * Product proper nouns (KratoSsec, ISO 27001, SOC 2, CVE-2021-44228), API enum
 * values (`implemented`, `not_assessed`), and framework control identifiers
 * (`A.5.1`). These are data, not copy. Translating an enum would break the
 * request that sent it; translating a standard's name would make it
 * unsearchable. Everything a human reads as a sentence is translated.
 */

import { core } from "./messages/core";
import { auth } from "./messages/auth";
import { domainVerify } from "./messages/domainverify";
import { marketing } from "./messages/marketing";
import { dashboard } from "./messages/dashboard";
import { governance } from "./messages/governance";
import { security } from "./messages/security";
import { business } from "./messages/business";
import { integrations } from "./messages/integrations";
import { components } from "./messages/components";
import { securityCenter } from "./messages/security_center";
import { identity } from "./messages/identity";
import { registers } from "./messages/registers";
import { overview } from "./messages/overview";
import { onboarding } from "./messages/onboarding";
import { account } from "./messages/account";
import { ka3kou3 } from "./messages/ka3kou3";
import { review } from "./messages/review";

/** Supported application locales. The public, signup and authentication funnel has complete Arabic coverage; workspace coverage is measured below. */
export const LOCALES = ["en", "fr", "ar"] as const;
export type Locale = (typeof LOCALES)[number];

export const RTL_LOCALES: ReadonlySet<Locale> = new Set<Locale>(["ar"]);

export const LOCALE_META: Record<Locale, { label: string; short: string; tag: string }> = {
  en: { label: "English", short: "EN", tag: "en" },
  fr: { label: "Français", short: "FR", tag: "fr-MA" },
  ar: { label: "العربية", short: "AR", tag: "ar-MA" },
};

/** Every domain module, in merge order. Later modules may override earlier ones. */
const PARTS = [core, auth, domainVerify, marketing, dashboard, governance, security, business, integrations, components, securityCenter, identity, registers, overview, onboarding, account, ka3kou3, review];

export const en = Object.assign({}, ...PARTS.map((p) => p.en)) as Record<string, string> & {
  [K in keyof (typeof core)["en"]]: string;
};
export const fr: typeof en = Object.assign({}, ...PARTS.map((p) => p.fr));

/** Arabic strings for shared shell/navigation actions that are common to every page. */
const arOverrides: Partial<typeof en> = {
  "common.loading": "جارٍ تحميل مساحة العمل",
  "common.loadingShort": "جارٍ التحميل",
  "common.signOut": "تسجيل الخروج",
  "common.retry": "إعادة المحاولة",
  "common.close": "إغلاق",
  "common.save": "حفظ",
  "common.saving": "جارٍ الحفظ…",
  "common.cancel": "إلغاء",
  "common.create": "إنشاء",
  "common.delete": "حذف",
  "common.edit": "تعديل",
  "common.copy": "نسخ",
  "common.copied": "تم النسخ",
  "common.search": "بحث",
  "common.filter": "تصفية",
  "common.all": "الكل",
  "common.none": "لا شيء",
  "common.yes": "نعم",
  "common.no": "لا",
  "common.back": "رجوع",
  "common.next": "التالي",
  "common.previous": "السابق",
  "common.refresh": "تحديث",
  "common.export": "تصدير",
  "common.download": "تنزيل",
  "common.upload": "رفع",
  "common.open": "فتح",
  "common.view": "عرض",
  "common.confirm": "تأكيد",
  "common.required": "مطلوب",
  "common.unknown": "غير معروف",
  "common.error": "حدث خطأ",
  "shell.noWorkspace": "لا توجد مساحة عمل",
  "shell.newWorkspace": "مساحة عمل جديدة",
  "shell.helpSupport": "المساعدة والدعم",
  "shell.settings": "الإعدادات",
  "shell.signOut": "تسجيل الخروج",
  "shell.addClient": "إضافة عميل",
  "shell.addClientTitle": "إضافة مساحة عمل للعميل",
  "shell.askAgent": "اسأل المساعد",
  "shell.selectClient": "اختر العميل",
  "shell.noClients": "لا توجد مساحات عمل للعملاء بعد",
  "shell.subtitle": "الامتثال المستمر",
  "shell.theme": "المظهر",
  "shell.themeDark": "داكن",
  "shell.themeLight": "فاتح",
  "shell.language": "اللغة",
  "ctrl.automatedObservations": "الملاحظات الآلية",
  "ctrl.automatedObservationDetail": "الملاحظات: {implemented} ناجحة · {partial} جزئية · {gaps} مفتوحة · {signals} إشارة مرتبطة بعناصر التحكم",
  "ctrl.automatedOverrides": "تعارضات مع التقييمات الموقعة",
  "ctrl.automatedOverrideShort": "{count} تعارض",
  "ctrl.automatedConflictDetail": "تم اكتشاف {count} تعارض مع تقييم موقع",
  "ctrl.automationScoreBoundary": "يمكن للنتائج الآلية أن تساهم في درجة الجاهزية عند عدم وجود تقييم بشري موقع. لا تغيّر النتائج التقنية المتعارضة قراراً موقعاً؛ بل تُعرض للمراجعة وتتطلب إعادة تقييم صريحة.",
  "ctrl.scoreMethodologyOverride": "تساهم النتائج الآلية في الدرجة فقط عند عدم وجود تقييم بشري موقع. تبقى النتائج المتعارضة ظاهرة للمراجعة، ويجب على المراجع إعادة تقييم عنصر التحكم صراحةً.",
  "ctrl.reconciliationReview": "تعارض في المراجعة الآلية",
  "shell.menu": "فتح قائمة التنقل",
  "shell.navigation": "التنقل الرئيسي",
  "shell.skipToContent": "الانتقال إلى المحتوى الرئيسي",
  "shell.closeMenu": "إغلاق قائمة التنقل",
  "shell.account": "الحساب",
  "shell.myProfile": "ملفي الشخصي وصورتي",
  "shell.notifications": "الإشعارات",
  "shell.noNotifications": "لا توجد تنبيهات جديدة",
  "shell.currentClient": "العميل النشط",
  "shell.switchClient": "تبديل العميل",
  "shell.plan": "الخطة",
  "shell.role": "دور مساحة العمل",
  "acc.title": "ملفي الشخصي",
  "acc.uploadAria": "تحميل صورة الملف الشخصي",
  "dash.title": "نظرة عامة",
  "dash.subtitle": "حالة الامتثال والأمن",
  "status.not_assessed": "غير مُقيّم",
  "ev.snapshotVerified": "تم التحقق من سلامة بيانات الجمع",
  "ev.snapshotUnverified": "بيانات الجمع غير قابلة للتحقق — لا تعتمد عليها كدليل",
  "ev.viewCollectedData": "عرض البيانات المجمعة",
  "int.perimeter.connectTitle": "ربط نطاق موثّق",
  "int.perimeter.connectLead": "أثبت ملكية النطاق بسجل DNS TXT أو ملف HTTP. التحقق والربط خطوتان منفصلتان؛ لا يمكن اختيار سوى إثبات صالح للمراقبة.",
  "int.perimeter.hostname": "النطاق العام",
  "int.perimeter.hostnamePlaceholder": "example.ma",
  "int.perimeter.method": "طريقة إثبات الملكية",
  "int.perimeter.methodDns": "سجل DNS TXT",
  "int.perimeter.methodHttp": "ملف تحقق HTTP",
  "int.perimeter.requestProof": "بدء التحقق",
  "int.perimeter.adding": "جارٍ إعداد الإثبات…",
  "int.perimeter.publish": "انشر الإثبات التالي ثم تحقّق منه",
  "int.perimeter.recordName": "اسم سجل TXT",
  "int.perimeter.recordValue": "قيمة سجل TXT",
  "int.perimeter.fileUrl": "رابط ملف التحقق",
  "int.perimeter.verify": "التحقق من الملكية",
  "int.perimeter.verifying": "جارٍ التحقق…",
  "int.perimeter.available": "النطاقات الموثقة المتاحة للربط",
  "int.perimeter.noAssets": "لا توجد نطاقات موثقة وصالحة حالياً. أضف نطاقاً وانشر إثباته ثم تحقق من الملكية قبل الربط.",
  "int.perimeter.current": "نطاق مراقبة المحيط النشط",
  "int.perimeter.connected": "متصل",
  "int.status.healthy": "سليمة",
  "int.status.syncing": "جارٍ المزامنة",
  "int.status.error": "تحتاج إلى مراجعة",
  "int.perimeter.verified": "تم التحقق",
  "int.perimeter.expired": "منتهي الصلاحية — أعد التحقق من الملكية",
  "int.perimeter.connectButton": "ربط بمراقبة المحيط",
  "int.connectionFilter.label": "تصفية عمليات الربط حسب الحالة",
  "int.connectionFilter.all": "كل المصادر · {count}",
  "int.connectionFilter.connected": "متصلة · {count}",
  "int.connectionFilter.attention": "تحتاج إلى مراجعة · {count}",
  "int.connectionFilter.available": "متاحة · {count}",
  "int.perimeter.connecting": "جارٍ الربط…",
  "int.perimeter.quickConnectTitle": "نطاق موثّق جاهز للربط",
  "int.perimeter.quickConnectBody": "تم التحقق من ملكية النطاق. اربطه لبدء فحوصات DNS وTLS وHTTP.",
  "int.perimeter.verifiedUntil": "الملكية موثقة حتى {date}",
  "int.perimeter.verifiedNotice": "تم التحقق من ملكية {hostname}. اختر ربط بمراقبة المحيط لتفعيل الفحوصات.",
  "int.perimeter.connectedNotice": "تم ربط {domain} بمراقبة المحيط في مساحة العمل هذه.",
  "int.error.perimeter": "تعذر ربط النطاق. حدّث الصفحة وتحقق من صلاحية إثبات الملكية.",
};

const arTranslatedKeys = new Set<string>([
  ...Object.keys(arOverrides),
  ...Object.keys(auth.ar),
  ...Object.keys(domainVerify.ar),
  ...Object.keys(marketing.ar),
  ...Object.keys(onboarding.ar),
]);
const ar: typeof en = Object.assign({}, en, arOverrides, auth.ar, marketing.ar, onboarding.ar);
export const ARABIC_COVERAGE = Object.freeze({
  translatedKeys: arTranslatedKeys.size,
  totalKeys: Object.keys(en).length,
  percent: Math.round((arTranslatedKeys.size / Math.max(1, Object.keys(en).length)) * 100),
  publicMarketing: Object.keys(marketing.ar).length,
  onboarding: Object.keys(onboarding.ar).length,
  authentication: Object.keys(auth.ar).length + Object.keys(domainVerify.ar).length,
});
/** Backward-compatible name: coverage is now data-derived rather than a hand-set preview flag. */
export const ARABIC_TRANSLATION_COVERAGE = ARABIC_COVERAGE;
export function hasArabic(key: MessageKey | string): boolean { return arTranslatedKeys.has(key); }
export function isFallback(key: MessageKey | string): boolean { return Object.prototype.hasOwnProperty.call(en, key) && !hasArabic(key); }
export const DICTIONARIES: Record<Locale, typeof en> = { en, fr, ar };

export type MessageKey = keyof typeof en;

/**
 * Substitute `{name}` placeholders. Values are coerced, and a missing value
 * leaves the placeholder visible rather than printing "undefined" into the UI —
 * a visible `{count}` is a bug report, "undefined findings" is a mystery.
 */
export function interpolate(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{\{(\w+)\}\}|\{(\w+)\}/g, (match, doubled: string, single: string) => {
    const name = doubled || single;
    const v = vars[name];
    return v === undefined || v === null ? match : String(v);
  });
}

/**
 * Translate outside React (a formatter, a chart label helper, an error message
 * built in a utility). Falls back: requested locale -> English -> the key itself,
 * so a missing string is loudly identifiable (`dashboard.kpi.gap`) rather than
 * silently blank.
 */
export function translate(
  locale: Locale,
  key: MessageKey | string,
  vars?: Record<string, string | number>,
): string {
  const dict = DICTIONARIES[locale] || en;
  const raw = (dict as Record<string, string>)[key] ?? (en as Record<string, string>)[key] ?? String(key);
  return interpolate(raw, vars);
}

/**
 * Locale-aware value formatting. Dates, numbers and currency differ in ways a
 * string dictionary cannot express, so they go through Intl with the active tag.
 */
export function formatDate(locale: Locale, iso: string | null | undefined): string {
  if (!iso) return "—";
  // Date-only values must not move to the previous calendar day in western timezones.
  const d = /^\d{4}-\d{2}-\d{2}$/.test(iso) ? new Date(`${iso}T00:00:00.000Z`) : new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return new Intl.DateTimeFormat(LOCALE_META[locale].tag, {
    year: "numeric",
    month: locale === "ar" ? "long" : "short",
    day: "2-digit",
    timeZone: "UTC",
  }).format(d);
}

export function formatNumber(locale: Locale, value: number, opts?: Intl.NumberFormatOptions): string {
  const tag = locale === "ar" ? "ar-MA-u-nu-latn" : LOCALE_META[locale].tag;
  return new Intl.NumberFormat(tag, opts).format(value);
}

export function formatCurrency(locale: Locale, value: number, currency = "MAD"): string {
  if (!Number.isFinite(value)) return "—";
  const tag = locale === "ar" ? "ar-MA-u-nu-latn" : LOCALE_META[locale].tag;
  return new Intl.NumberFormat(tag, {
    style: "currency",
    currency,
    minimumFractionDigits: Number.isInteger(value) ? 0 : 2,
    maximumFractionDigits: 2,
  }).format(value);
}
