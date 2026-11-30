/**
 * Marketing taxonomy. Numerical inventory values are returned by
 * GET /api/catalogue/facts; this module contains labels only.
 *
 * Framework display names below are a curated marketing selection, not the full
 * catalogue and never used as the source of catalogue totals.
 */
export const PROVIDER_LABELS: Record<string, string> = {
  aws: "Amazon Web Services",
  azure: "Microsoft Azure",
  gcp: "Google Cloud",
  google_workspace: "Google Workspace",
  cloudflare: "Cloudflare",
  entra: "Microsoft Entra ID",
  kubernetes: "Kubernetes",
  okta: "Okta",
  database: "Databases",
  databases: "Databases",
  mdm: "MDM / Endpoints",
  perimeter: "Perimeter / DNS",
  github: "GitHub",
  cicd: "CI / CD",
};

/**
 * Live catalogue facts, fetched from `GET /api/catalogue/facts`.
 *
 * Numerical facts are read from the backend. This prevents the marketing page from
 * silently diverging after the next framework, check pack or detection-template change.
 *
 * Every field is optional because the page must still render when the request fails --
 * but a missing value RENDERS AS NOTHING, never as a plausible-looking default. An
 * invented count is the failure mode this whole module exists to remove.
 */
export type CatalogueFacts = {
  frameworks: {
    total: number;
    curated: number;
    reference: number;
    controls: number;
    categories: Record<string, number>;
    regions: Record<string, number>;
  };
  technical_checks: {
    total: number;
    providers: number;
    by_provider: Record<string, number>;
  };
  vulnerability_templates: {
    total: number;
    validation_errors: number;
    validated: boolean;
  };
};

export const EMPTY_FACTS: CatalogueFacts = {
  frameworks: { total: 0, curated: 0, reference: 0, controls: 0, categories: {}, regions: {} },
  technical_checks: { total: 0, providers: 0, by_provider: {} },
  vulnerability_templates: { total: 0, validation_errors: 0, validated: false },
};

/**
 * A featured subset of framework names, grouped the way a buyer thinks about them: what a global
 * customer asks for, what the EU mandates, what the US requires, and what a
 * Moroccan or regional regulator requires. `id` doubles as the `mk.fw.<id>`
 * message key, so a standard cannot be listed here without a description in both
 * English and French.
 */
export type FrameworkGroup = "global" | "eu" | "us" | "regional";

export type Framework = {
  id: string;
  /** Display title — a standard's own name, never translated. */
  name: string;
  group: FrameworkGroup;
};

export const FRAMEWORKS: Framework[] = [
  { id: "iso27001", name: "ISO/IEC 27001:2022", group: "global" },
  { id: "soc2", name: "SOC 2 (TSC)", group: "global" },
  { id: "soc1", name: "SOC 1", group: "global" },
  { id: "soc3", name: "SOC 3", group: "global" },
  { id: "iso42001", name: "ISO/IEC 42001:2023", group: "global" },
  { id: "iso27701", name: "ISO/IEC 27701:2019", group: "global" },
  { id: "iso27017", name: "ISO/IEC 27017:2015", group: "global" },
  { id: "iso27018", name: "ISO/IEC 27018:2019", group: "global" },
  { id: "iso22301", name: "ISO 22301:2019", group: "global" },
  { id: "iso9001", name: "ISO 9001:2015", group: "global" },
  { id: "asvs", name: "OWASP ASVS 5.0", group: "global" },
  { id: "cis", name: "CIS Controls v8.1", group: "global" },
  { id: "mvsp", name: "MVSP", group: "global" },
  { id: "hitrust", name: "HITRUST CSF", group: "global" },
  { id: "custom", name: "Custom Frameworks", group: "global" },

  { id: "gdpr", name: "GDPR", group: "eu" },
  { id: "dora", name: "DORA", group: "eu" },
  { id: "nis2", name: "NIS2", group: "eu" },
  { id: "aiact", name: "EU AI Act", group: "eu" },
  { id: "bsic5", name: "BSI C5", group: "eu" },
  { id: "tisax", name: "TISAX", group: "eu" },

  { id: "pci", name: "PCI DSS v4.0", group: "us" },
  { id: "csf", name: "NIST CSF 2.0", group: "us" },
  { id: "hipaa", name: "HIPAA", group: "us" },
  { id: "cmmc", name: "CMMC 2.0", group: "us" },
  { id: "fedramp", name: "FedRAMP Rev 5", group: "us" },
  { id: "fedramp20x", name: "FedRAMP 20x", group: "us" },
  { id: "nist80053", name: "NIST SP 800-53 Rev 5", group: "us" },
  { id: "nist800171", name: "NIST SP 800-171 Rev 3", group: "us" },
  { id: "nistairmf", name: "NIST AI RMF 1.0", group: "us" },
  { id: "nycrr", name: "23 NYCRR 500", group: "us" },
  { id: "cjis", name: "CJIS Security Policy", group: "us" },
  { id: "sox", name: "SOX ITGC", group: "us" },
  { id: "usprivacy", name: "US Data Privacy", group: "us" },
  { id: "cri", name: "CRI Profile", group: "us" },
  { id: "sspa", name: "Microsoft SSPA", group: "us" },
  { id: "awsftr", name: "AWS FTR", group: "us" },

  { id: "loi0908", name: "Loi 09-08", group: "regional" },
  { id: "loi0520", name: "Loi 05-20", group: "regional" },
  { id: "cyberessentials", name: "Cyber Essentials", group: "regional" },
  { id: "essential8", name: "Essential Eight", group: "regional" },
  { id: "cps230", name: "CPS 230", group: "regional" },
  { id: "cps234", name: "CPS 234", group: "regional" },
  { id: "ofdss", name: "OFDSS", group: "regional" },
];

export const FRAMEWORK_GROUPS: FrameworkGroup[] = ["global", "eu", "us", "regional"];

export const PLANS = [
  { id: "starter", popular: false, href: "/register" },
  { id: "growth", popular: true, href: "/register" },
  { id: "scale", popular: false, href: "mailto:sales@kratossec.ma?subject=KratoSsec%20Scale" },
  { id: "sovereign", popular: false, href: "mailto:sales@kratossec.ma?subject=KratoSsec%20Sovereign" },
] as const;

export const ANNUAL_MONTHS_CHARGED = 10;
export const ANNUAL_DISCOUNT = 1 - ANNUAL_MONTHS_CHARGED / 12;
