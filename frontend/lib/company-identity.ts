import "server-only";

export type CompanyIdentity = {
  registered_name: string | null;
  legal_form: string | null;
  share_capital_mad: string | null;
  rc_number: string | null;
  rc_city: string | null;
  ice: string | null;
  fiscal_if: string | null;
  registered_address: string | null;
  publisher_name: string | null;
  publisher_contact: string | null;
  dpo_email: string | null;
  hosting_provider: string | null;
  hosting_address: string | null;
};

export type FooterLegalIdentity = Pick<
  CompanyIdentity,
  "registered_name" | "legal_form" | "rc_number" | "rc_city" | "ice" |
  "publisher_contact" | "dpo_email"
>;

function env(...names: string[]): string | null {
  for (const name of names) {
    const raw = process.env[name];
    if (raw && raw.trim()) return raw.trim();
  }
  return null;
}

/** Read public legal facts on the server; never use NEXT_PUBLIC_* aliases. */
export function readCompanyIdentity(): CompanyIdentity {
  return {
    registered_name: env("COMPANY_NAME", "LEGAL_REGISTERED_NAME"),
    legal_form: env("COMPANY_LEGAL_FORM", "LEGAL_LEGAL_FORM"),
    share_capital_mad: env("COMPANY_CAPITAL_MAD", "LEGAL_SHARE_CAPITAL_MAD"),
    rc_number: env("COMPANY_RC"),
    rc_city: env("COMPANY_RC_CITY", "COMPANY_CITY"),
    ice: env("COMPANY_ICE"),
    fiscal_if: env("COMPANY_IF"),
    registered_address: env("COMPANY_ADDRESS"),
    publisher_name: env("PUBLISHER_NAME"),
    publisher_contact: env("PUBLISHER_CONTACT"),
    dpo_email: env("DPO_EMAIL"),
    hosting_provider: env("COMPANY_HOSTING_PROVIDER", "HOSTING_PROVIDER"),
    hosting_address: env("COMPANY_HOSTING_ADDRESS", "HOSTING_REGION"),
  };
}
